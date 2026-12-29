package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
)

// ManifestError carries a typed RTAM failure code for boundary/integrity violations.
type ManifestError struct {
	Code    string
	Details []string
}

func (e *ManifestError) Error() string {
	if len(e.Details) == 0 {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, strings.Join(e.Details, "; "))
}

// FileRecord is one canonical entry in a SHA-256 source manifest.
type FileRecord struct {
	Path              string `json:"path"`
	ExistsInCandidate bool   `json:"exists_in_candidate"`
	FileMode          string `json:"file_mode"`
	ContentSHA256     string `json:"content_sha256"`
}

// ChangedEntry retains status and rename metadata alongside canonical hashing.
type ChangedEntry struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Status  string `json:"status"` // A, M, D, R, U
}

// ManifestResult holds the canonical source manifest hash and changed path details.
type ManifestResult struct {
	CanonicalHash string         `json:"canonical_hash"`
	Records       []FileRecord   `json:"records"`
	Entries       []ChangedEntry `json:"entries"`
	VerifiedFiles []string       `json:"verified_files"`
}

// ManifestReq specifies inputs for BuildSourceManifest and BuildCommittedNetManifest.
type ManifestReq struct {
	Git               *GitClient
	ServiceRelDir     string
	BaseSHA           string
	CommitSHA         string
	AllowedRepoGlobs  []string
	ProtectedPaths    []string
	ExcludedBuildDirs []string
}

// BuildSourceManifest inspects the working tree vs baseSHA using strictly read-only Git queries
// and enforces allowed_paths, protected_paths, ignored-source, symlink, submodule, and LFS policies.
func BuildSourceManifest(ctx context.Context, req ManifestReq) (*ManifestResult, error) {
	statusEntries, err := req.Git.StatusPorcelain(ctx)
	if err != nil {
		return nil, err
	}
	diffEntries, err := req.Git.DiffNameStatus(ctx, req.BaseSHA, "")
	if err != nil {
		return nil, err
	}
	merged := mergeWorkingDiffAndStatus(diffEntries, statusEntries)
	entries, exposedProtected, outOfScope := filterWorkingManifestEntries(merged, req)
	if len(outOfScope) > 0 {
		sort.Strings(outOfScope)
		return nil, &ManifestError{Code: "OUT_OF_SCOPE_EDIT", Details: outOfScope}
	}
	if err := checkProtectedTracked(ctx, req.Git, req.ServiceRelDir, req.ProtectedPaths, exposedProtected); err != nil {
		return nil, err
	}
	if err := checkSubmodulesAndLFS(ctx, req.Git, entries, req.AllowedRepoGlobs); err != nil {
		return nil, err
	}
	if err := checkIgnoredSources(ctx, req.Git, req.ServiceRelDir, req.AllowedRepoGlobs, req.ProtectedPaths, req.ExcludedBuildDirs); err != nil {
		return nil, err
	}
	records, verifiedFiles, err := hashWorkingEntries(req.Git.RepoRoot, entries)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	sort.Strings(verifiedFiles)
	canonicalHash, err := hashRecordsErr(records)
	if err != nil {
		return nil, err
	}
	return &ManifestResult{CanonicalHash: canonicalHash, Records: records, Entries: entries, VerifiedFiles: verifiedFiles}, nil
}

func mergeWorkingDiffAndStatus(diffEntries []DiffEntry, statusEntries []PorcelainEntry) map[string]ChangedEntry {
	merged := map[string]ChangedEntry{}
	for _, d := range diffEntries {
		merged[d.Path] = ChangedEntry{Path: d.Path, OldPath: d.OldPath, Status: d.Status}
	}
	for _, s := range statusEntries {
		applyPorcelainEntry(merged, s)
	}
	return merged
}

func applyPorcelainEntry(merged map[string]ChangedEntry, s PorcelainEntry) {
	p := filepath.ToSlash(s.Path)
	oldP := filepath.ToSlash(s.OldPath)
	st := normalizePorcelainStatus(s.XY)
	if st == "D" {
		if prev, ok := merged[p]; ok && prev.Status == "U" {
			merged[p] = ChangedEntry{Path: p, Status: "M"}
			return
		}
		merged[p] = ChangedEntry{Path: p, Status: "D"}
		return
	}
	if st == "R" && oldP != "" {
		if prev, ok := merged[oldP]; !ok || prev.Status != "U" {
			delete(merged, oldP)
		}
		merged[p] = ChangedEntry{Path: p, OldPath: oldP, Status: "R"}
		return
	}
	if prev, exists := merged[p]; !exists || st == "U" {
		if exists && prev.Status == "D" && st == "U" {
			merged[p] = ChangedEntry{Path: p, Status: "M"}
			return
		}
		merged[p] = ChangedEntry{Path: p, OldPath: oldP, Status: st}
	}
}

func filterWorkingManifestEntries(merged map[string]ChangedEntry, req ManifestReq) (entries []ChangedEntry, exposedProtected, outOfScope []string) {
	for _, e := range merged {
		if isExcludedBuildPath(e.Path, req.ServiceRelDir, req.ExcludedBuildDirs) {
			continue
		}
		if e.OldPath != "" && !config.MatchesAny(req.AllowedRepoGlobs, e.OldPath) {
			outOfScope = append(outOfScope, e.OldPath)
		}
		if !config.MatchesAny(req.AllowedRepoGlobs, e.Path) {
			outOfScope = append(outOfScope, e.Path)
		}
		if isProtectedPath(e.Path, req.ServiceRelDir, req.ProtectedPaths) ||
			(e.OldPath != "" && isProtectedPath(e.OldPath, req.ServiceRelDir, req.ProtectedPaths)) {
			exposedProtected = append(exposedProtected, e.Path)
		}
		entries = append(entries, e)
	}
	return entries, exposedProtected, outOfScope
}

// BuildCommittedNetManifest computes the canonical net manifest from baseSHA to commitSHA.
func BuildCommittedNetManifest(ctx context.Context, req ManifestReq) (*ManifestResult, error) {
	rawEntries, err := req.Git.DiffRaw(ctx, req.BaseSHA, req.CommitSHA)
	if err != nil {
		return nil, err
	}
	var outOfScope, exposedProtected, verifiedFiles []string
	var records []FileRecord
	var entries []ChangedEntry

	for _, d := range rawEntries {
		p, oldP := filepath.ToSlash(d.Path), filepath.ToSlash(d.OldPath)
		if !config.MatchesAny(req.AllowedRepoGlobs, p) {
			outOfScope = append(outOfScope, p)
		}
		if oldP != "" && !config.MatchesAny(req.AllowedRepoGlobs, oldP) {
			outOfScope = append(outOfScope, oldP)
		}
		if isProtectedPath(p, req.ServiceRelDir, req.ProtectedPaths) ||
			(oldP != "" && isProtectedPath(oldP, req.ServiceRelDir, req.ProtectedPaths)) {
			exposedProtected = append(exposedProtected, p)
		}
		entries = append(entries, ChangedEntry{Path: p, OldPath: oldP, Status: d.Status})
		recs, vf, rerr := buildCommittedRecordsForEntry(ctx, req.Git, req.CommitSHA, d, p, oldP)
		if rerr != nil {
			return nil, rerr
		}
		records = append(records, recs...)
		verifiedFiles = append(verifiedFiles, vf)
	}
	if len(outOfScope) > 0 {
		return nil, &ManifestError{Code: "OUT_OF_SCOPE_EDIT", Details: outOfScope}
	}
	if len(exposedProtected) > 0 {
		return nil, &ManifestError{Code: "PROTECTED_FILE_EXPOSED", Details: exposedProtected}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Path < records[j].Path })
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	sort.Strings(verifiedFiles)
	canonicalHash, err := hashRecordsErr(records)
	if err != nil {
		return nil, err
	}
	return &ManifestResult{CanonicalHash: canonicalHash, Records: records, Entries: entries, VerifiedFiles: verifiedFiles}, nil
}

func buildCommittedRecordsForEntry(ctx context.Context, git *GitClient, commitSHA string, d DiffEntry, p, oldP string) ([]FileRecord, string, error) {
	var records []FileRecord
	if d.Status == "R" && oldP != "" {
		records = append(records, FileRecord{Path: oldP, ExistsInCandidate: false, FileMode: "000000"})
	}
	if d.Status == "D" {
		records = append(records, FileRecord{Path: p, ExistsInCandidate: false, FileMode: "000000"})
		return records, p, nil
	}
	blob, err := git.ShowFile(ctx, commitSHA, p)
	if err != nil {
		return nil, "", err
	}
	mode := normalizeMode(d.NewMode)
	digest := sha256Hex(blob)
	if mode == "120000" {
		resolved, targetBlob, serr := resolveCommittedSymlinkChain(ctx, git, commitSHA, p, strings.TrimSpace(string(blob)))
		if serr != nil {
			return nil, "", serr
		}
		targetDigest := "MISSING"
		if targetBlob != nil {
			targetDigest = sha256Hex(targetBlob)
		}
		digest = sha256Hex([]byte("symlink:" + resolved + ":" + targetDigest))
	}
	records = append(records, FileRecord{Path: p, ExistsInCandidate: true, FileMode: mode, ContentSHA256: digest})
	return records, p, nil
}

// BuildProtectedInputsManifest hashes protected local files (never storing secret values).
func BuildProtectedInputsManifest(repoRoot, serviceRelDir string, protectedPaths []string) (string, error) {
	sorted := append([]string(nil), protectedPaths...)
	sort.Strings(sorted)
	items := make(map[string]string, len(sorted))
	matchedByPattern, err := expandProtectedGlobMatches(repoRoot, serviceRelDir, sorted)
	if err != nil {
		return "", err
	}
	for _, pat := range sorted {
		repoRelPat := joinServicePath(serviceRelDir, pat)
		matches := matchedByPattern[repoRelPat]
		if len(matches) == 0 {
			items[repoRelPat] = "MISSING"
			continue
		}
		for _, repoRel := range matches {
			full := filepath.Join(repoRoot, filepath.FromSlash(repoRel))
			info, err := os.Lstat(full)
			if err != nil {
				if os.IsNotExist(err) {
					items[repoRel] = "MISSING"
					continue
				}
				return "", err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if _, err := resolveSymlinkInRepo(repoRoot, full); err != nil {
					return "", err
				}
			}
			data, err := os.ReadFile(full)
			if err != nil {
				return "", err
			}
			items[repoRel] = sha256Hex(data)
		}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

func hashWorkingEntries(repoRoot string, entries []ChangedEntry) ([]FileRecord, []string, error) {
	var records []FileRecord
	var verifiedFiles []string

	for _, e := range entries {
		if e.Status == "R" && e.OldPath != "" {
			records = append(records, FileRecord{
				Path:              e.OldPath,
				ExistsInCandidate: false,
				FileMode:          "000000",
				ContentSHA256:     "",
			})
		}
		if e.Status == "D" {
			records = append(records, FileRecord{
				Path:              e.Path,
				ExistsInCandidate: false,
				FileMode:          "000000",
				ContentSHA256:     "",
			})
			verifiedFiles = append(verifiedFiles, e.Path)
			continue
		}

		full := filepath.Join(repoRoot, filepath.FromSlash(e.Path))
		info, err := os.Lstat(full)
		if err != nil {
			if os.IsNotExist(err) {
				records = append(records, FileRecord{
					Path:              e.Path,
					ExistsInCandidate: false,
					FileMode:          "000000",
					ContentSHA256:     "",
				})
				continue
			}
			return nil, nil, err
		}
		if info.IsDir() {
			// Untracked dir (should not happen with -uall unless submodule dir).
			continue
		}

		mode, digest, ferr := hashWorkingFileOrSymlink(repoRoot, full, info)
		if ferr != nil {
			return nil, nil, ferr
		}

		records = append(records, FileRecord{
			Path:              e.Path,
			ExistsInCandidate: true,
			FileMode:          mode,
			ContentSHA256:     digest,
		})
		verifiedFiles = append(verifiedFiles, e.Path)
	}

	sort.Slice(records, func(i, j int) bool { return records[i].Path < records[j].Path })
	return records, verifiedFiles, nil
}

func hashWorkingFileOrSymlink(repoRoot, full string, info os.FileInfo) (string, string, error) {
	if info.Mode()&os.ModeSymlink != 0 {
		resolvedAbs, err := resolveSymlinkInRepo(repoRoot, full)
		if err != nil {
			return "", "", err
		}
		rootEval := filepath.Clean(repoRoot)
		if realRoot, eerr := filepath.EvalSymlinks(rootEval); eerr == nil {
			rootEval = realRoot
		}
		resolvedRel, rerr := filepath.Rel(rootEval, resolvedAbs)
		if rerr != nil {
			return "", "", rerr
		}
		targetHash := "MISSING"
		if targetBytes, rerr := os.ReadFile(resolvedAbs); rerr == nil {
			targetHash = sha256Hex(targetBytes)
		}
		return "120000", sha256Hex([]byte("symlink:" + filepath.ToSlash(resolvedRel) + ":" + targetHash)), nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", "", err
	}
	mode := "100644"
	if info.Mode()&0o111 != 0 {
		mode = "100755"
	}
	return mode, sha256Hex(data), nil
}

func checkProtectedTracked(ctx context.Context, git *GitClient, serviceRelDir string, protectedPaths, alreadyExposed []string) error {
	exposed := append([]string(nil), alreadyExposed...)
	if len(protectedPaths) > 0 {
		tracked, err := git.LsFiles(ctx)
		if err != nil {
			return err
		}
		for _, t := range tracked {
			if isProtectedPath(t, serviceRelDir, protectedPaths) {
				exposed = append(exposed, t)
			}
		}
		// Check if any existing protected file on disk is NOT ignored by Git.
		ignored, err := git.LsFiles(ctx, "--others", "--ignored", "--exclude-standard")
		if err != nil {
			return err
		}
		ignoredSet := make(map[string]struct{}, len(ignored))
		for _, ig := range ignored {
			ignoredSet[ig] = struct{}{}
		}
		matchedByPattern, err := expandProtectedGlobMatches(git.RepoRoot, serviceRelDir, protectedPaths)
		if err != nil {
			return err
		}
		for _, matches := range matchedByPattern {
			for _, repoRel := range matches {
				if _, isIg := ignoredSet[repoRel]; !isIg {
					exposed = append(exposed, repoRel)
				}
			}
		}
	}
	if len(exposed) > 0 {
		sort.Strings(exposed)
		return &ManifestError{Code: "PROTECTED_FILE_EXPOSED", Details: dedupeStrings(exposed)}
	}
	return nil
}

func checkSubmodulesAndLFS(ctx context.Context, git *GitClient, entries []ChangedEntry, allowedRepoGlobs []string) error {
	out, err := runGit(ctx, git.RepoRoot, "ls-files", "--stage", "-z")
	if err != nil {
		return err
	}
	var bad []string
	for _, tok := range strings.Split(string(out), "\x00") {
		if tok == "" {
			continue
		}
		tabIdx := strings.IndexByte(tok, '\t')
		if tabIdx < 0 {
			continue
		}
		meta := tok[:tabIdx]
		p := filepath.ToSlash(tok[tabIdx+1:])
		if strings.HasPrefix(meta, "160000 ") && config.MatchesAny(allowedRepoGlobs, p) {
			for _, e := range entries {
				if e.Path == p || e.OldPath == p {
					bad = append(bad, p+" (submodule)")
				}
			}
		}
	}
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		full := filepath.Join(git.RepoRoot, filepath.FromSlash(e.Path))
		if isLFSPointerFile(full) {
			bad = append(bad, e.Path+" (git-lfs)")
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return &ManifestError{Code: "UNSUPPORTED_SUBMODULE_OR_LFS", Details: dedupeStrings(bad)}
	}
	return nil
}

func isLFSPointerFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var buf [64]byte
	n, rerr := f.Read(buf[:])
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return false
	}
	return strings.HasPrefix(string(buf[:n]), "version https://git-lfs.github.com/spec/v1")
}

func checkIgnoredSources(
	ctx context.Context,
	git *GitClient,
	serviceRelDir string,
	allowedRepoGlobs []string,
	protectedPaths []string,
	excludedBuildDirs []string,
) error {
	ignored, err := git.LsFiles(ctx, "--others", "--ignored", "--exclude-standard")
	if err != nil {
		return err
	}
	var bad []string
	for _, ig := range ignored {
		p := filepath.ToSlash(ig)
		if !config.MatchesAny(allowedRepoGlobs, p) {
			continue
		}
		if isProtectedPath(p, serviceRelDir, protectedPaths) {
			continue
		}
		if isExcludedBuildPath(p, serviceRelDir, excludedBuildDirs) {
			continue
		}
		bad = append(bad, p)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return &ManifestError{Code: "IGNORED_SOURCE_FILE", Details: bad}
	}
	return nil
}

func resolveSymlinkInRepo(repoRoot, linkPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(linkPath)
	if err != nil {
		rawTarget, rerr := os.Readlink(linkPath)
		if rerr != nil {
			return "", &ManifestError{Code: "SYMLINK_ESCAPE_DETECTED", Details: []string{linkPath}}
		}
		if filepath.IsAbs(rawTarget) {
			resolved = filepath.Clean(rawTarget)
		} else {
			resolved = filepath.Clean(filepath.Join(filepath.Dir(linkPath), rawTarget))
		}
	}
	rootClean := filepath.Clean(repoRoot)
	if realRoot, err := filepath.EvalSymlinks(rootClean); err == nil {
		rootClean = realRoot
	}
	rel, err := filepath.Rel(rootClean, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", &ManifestError{Code: "SYMLINK_ESCAPE_DETECTED", Details: []string{linkPath + " -> " + resolved}}
	}
	return resolved, nil
}

func resolveRepoRelativeTarget(repoRoot, linkRepoPath, rawTarget string) (string, error) {
	if filepath.IsAbs(rawTarget) {
		return "", &ManifestError{Code: "SYMLINK_ESCAPE_DETECTED", Details: []string{linkRepoPath + " -> " + rawTarget}}
	}
	joined := filepath.Clean(filepath.Join(filepath.Dir(filepath.FromSlash(linkRepoPath)), filepath.FromSlash(rawTarget)))
	slash := filepath.ToSlash(joined)
	if slash == ".." || strings.HasPrefix(slash, "../") {
		return "", &ManifestError{Code: "SYMLINK_ESCAPE_DETECTED", Details: []string{linkRepoPath + " -> " + rawTarget}}
	}
	_ = repoRoot
	return slash, nil
}

func resolveCommittedSymlinkChain(ctx context.Context, git *GitClient, commitSHA, linkRepoPath, initialTarget string) (string, []byte, error) {
	cur := linkRepoPath
	target := initialTarget
	for hop := 0; hop < 8; hop++ {
		next, err := resolveRepoRelativeTarget(git.RepoRoot, cur, target)
		if err != nil {
			return "", nil, err
		}
		lsOut, lerr := runGit(ctx, git.RepoRoot, "ls-tree", "-z", commitSHA, "--", next)
		if lerr != nil || len(lsOut) == 0 {
			return next, nil, nil
		}
		line := strings.TrimSuffix(string(lsOut), "\x00")
		fields := strings.Fields(line)
		blob, berr := git.ShowFile(ctx, commitSHA, next)
		if berr != nil {
			return next, nil, nil
		}
		if len(fields) > 0 && fields[0] == "120000" {
			cur = next
			target = strings.TrimSpace(string(blob))
			continue
		}
		return next, blob, nil
	}
	return "", nil, &ManifestError{Code: "SYMLINK_ESCAPE_DETECTED", Details: []string{linkRepoPath + ": symlink loop"}}
}

func expandProtectedGlobMatches(repoRoot, serviceRelDir string, protectedPaths []string) (map[string][]string, error) {
	out := make(map[string][]string, len(protectedPaths))
	var globPatterns []string
	for _, pat := range protectedPaths {
		repoRelPat := joinServicePath(serviceRelDir, pat)
		if strings.ContainsAny(repoRelPat, "*?[") {
			globPatterns = append(globPatterns, repoRelPat)
			continue
		}
		full := filepath.Join(repoRoot, filepath.FromSlash(repoRelPat))
		if _, err := os.Lstat(full); err == nil {
			out[repoRelPat] = []string{repoRelPat}
		}
	}
	if len(globPatterns) == 0 {
		return out, nil
	}
	err := filepath.WalkDir(repoRoot, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".gocache", "bin", "obj", "target", ".gradle", "TestResults":
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		for _, gp := range globPatterns {
			if config.GlobMatch(gp, relSlash) {
				out[gp] = append(out[gp], relSlash)
			}
		}
		return nil
	})
	for k := range out {
		sort.Strings(out[k])
	}
	return out, err
}

func isProtectedPath(repoRelPath, serviceRelDir string, protectedPaths []string) bool {
	if config.MatchesAny(protectedPaths, repoRelPath) {
		return true
	}
	if stripped, ok := config.StripServiceRelDir(repoRelPath, serviceRelDir); ok {
		return config.MatchesAny(protectedPaths, stripped)
	}
	return false
}

func isExcludedBuildPath(repoRelPath, serviceRelDir string, excludedBuildDirs []string) bool {
	candidates := []string{filepath.ToSlash(repoRelPath)}
	if stripped, ok := config.StripServiceRelDir(repoRelPath, serviceRelDir); ok {
		candidates = append(candidates, stripped)
	}
	for _, p := range candidates {
		for _, dir := range excludedBuildDirs {
			d := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(dir), "./"), "/")
			if d == "" {
				continue
			}
			if p == d || strings.HasPrefix(p, d+"/") {
				return true
			}
		}
	}
	return false
}

func joinServicePath(serviceRelDir, rel string) string {
	svc := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(serviceRelDir), "./"), "/")
	r := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if svc == "" || svc == "." {
		return r
	}
	return svc + "/" + r
}

func normalizePorcelainStatus(xy string) string {
	if xy == "??" {
		return "U"
	}
	if strings.ContainsRune(xy, 'D') {
		return "D"
	}
	if strings.ContainsRune(xy, 'R') {
		return "R"
	}
	if strings.ContainsRune(xy, 'A') {
		return "A"
	}
	return "M"
}

func normalizeMode(m string) string {
	if m == "" {
		return "100644"
	}
	if v, err := strconv.ParseUint(m, 8, 32); err == nil {
		return fmt.Sprintf("%06o", v)
	}
	return m
}

func hashRecordsErr(records []FileRecord) (string, error) {
	if len(records) == 0 {
		records = []FileRecord{}
	}
	raw, err := json.Marshal(records)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// EmptyManifestHash returns the canonical SHA-256 hash of an empty source manifest.
func EmptyManifestHash() string {
	h, err := hashRecordsErr(nil)
	if err != nil {
		return ""
	}
	return h
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func dedupeStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	var out []string
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

// ComputePolicyManifestDigest hashes repo-root harness/CI and service-scoped policy files.
func ComputePolicyManifestDigest(ctx context.Context, git *GitClient, serviceRelDir string) (string, error) {
	tracked, err := git.LsFiles(ctx)
	if err != nil {
		return "", err
	}
	patternsRoot := []string{".claude/**", ".agents/**", ".github/workflows/**", ".gitlab-ci.yml"}
	patternsService := []string{"rtam.yaml", "scripts/verify-*", ".golangci.yml", ".golangci.yaml", "ruff.toml", ".editorconfig", "Directory.Build.props", "checkstyle.xml", "pmd.xml"}

	files := make(map[string]string)
	for _, rel := range tracked {
		p := filepath.ToSlash(rel)
		match := config.MatchesAny(patternsRoot, p)
		if !match {
			if stripped, ok := config.StripServiceRelDir(p, serviceRelDir); ok {
				match = config.MatchesAny(patternsService, stripped)
			}
		}
		if match {
			data, err := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(p)))
			if err == nil {
				files[p] = sha256Hex(data)
			} else {
				files[p] = "DELETED"
			}
		}
	}
	// Also include untracked rtam.yaml if present.
	rtamRel := joinServicePath(serviceRelDir, "rtam.yaml")
	if _, ok := files[rtamRel]; !ok {
		if data, err := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(rtamRel))); err == nil {
			files[rtamRel] = sha256Hex(data)
		}
	}
	raw, err := json.Marshal(files)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// Unused helper guard for fs import.
var _ fs.FileMode
