using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml;

public class Good {
    public void Run(dynamic db, string id) {
        var psi = new ProcessStartInfo { UseShellExecute = false };
        using var sha = SHA256.Create();
        var doc = new XmlDocument { XmlResolver = null };
    }
}
