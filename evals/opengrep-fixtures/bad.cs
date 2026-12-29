using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml;

public class Bad {
    public void Run(dynamic db, string id, dynamic policy, dynamic Html) {
        var psi = new ProcessStartInfo { UseShellExecute = true };
        using var md5 = MD5.Create();
        db.ExecuteSqlRaw("SELECT * FROM t WHERE id = " + id);
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        var opts = new { ValidateIssuerSigningKey = false };
        policy.AllowAnyOrigin();
        _ = Html.Raw(id);
    }
}
