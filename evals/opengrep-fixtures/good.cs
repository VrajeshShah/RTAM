using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml;

public class Good {
    public void Run(dynamic db, string id, dynamic policy, dynamic Html) {
        var psi = new ProcessStartInfo { UseShellExecute = false };
        using var sha = SHA256.Create();
        var doc = new XmlDocument { XmlResolver = null };
        var opts = new { ValidateIssuerSigningKey = true };
        policy.WithOrigins("https://example.com");
        _ = Html.Raw("<b>static</b>");
    }
}
