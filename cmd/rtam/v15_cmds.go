package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/engine"
)

func cmdWiki(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "show" {
		fsFlags := flag.NewFlagSet("wiki show", flag.ContinueOnError)
		root := fsFlags.String("root", ".", "repository root")
		jsonOut := fsFlags.Bool("json", false, "emit JSON")
		rest := args
		if len(rest) > 0 && rest[0] == "show" {
			rest = rest[1:]
		}
		if err := fsFlags.Parse(rest); err != nil {
			return err
		}
		absRoot, err := filepath.Abs(*root)
		if err != nil {
			return err
		}
		id, idx, err := engine.ReadWikiIndex(ctx, absRoot)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"wiki_id": id, "index": idx})
		}
		fmt.Printf("wiki_id: %s\n%s", id, idx)
		return nil
	}
	switch args[0] {
	case "add":
		return cmdWikiAdd(ctx, args[1:])
	case "lint":
		return cmdWikiLint(ctx, args[1:])
	default:
		return fmt.Errorf("unknown wiki action %q (want show|add|lint)", args[0])
	}
}

func cmdWikiAdd(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("wiki add", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository root")
	topic := fsFlags.String("topic", "", "topic slug (e.g. sqlite, auth, smoke)")
	title := fsFlags.String("title", "", "short note title")
	body := fsFlags.String("body", "", "concise note body (<= 300 words)")
	cite := fsFlags.String("cite", "", "comma-separated file:line citations")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	var citations []string
	for _, part := range strings.Split(*cite, ",") {
		if t := strings.TrimSpace(part); t != "" {
			citations = append(citations, t)
		}
	}
	path, err := engine.AddWikiEntry(ctx, absRoot, *topic, *title, *body, citations)
	if err != nil {
		return err
	}
	fmt.Printf("saved wiki note: %s\n", path)
	return nil
}

func cmdWikiLint(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("wiki lint", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	issues := engine.LintWiki(ctx, absRoot)
	if *jsonOut {
		return printJSON(map[string]any{"ok": len(issues) == 0, "issues": issues})
	}
	if len(issues) == 0 {
		fmt.Println("wiki lint: OK (no issues)")
		return nil
	}
	for _, iss := range issues {
		fmt.Printf("  WARN: %s\n", iss)
	}
	return fmt.Errorf("wiki lint found %d issue(s)", len(issues))
}
