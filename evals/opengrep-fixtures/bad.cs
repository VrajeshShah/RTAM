using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml;

public class Bad {
    public void Run(dynamic db, string id) {
        var psi = new ProcessStartInfo { UseShellExecute = true };
        using var md5 = MD5.Create();
        db.ExecuteSqlRaw("SELECT * FROM t WHERE id = " + id);
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
    }
}
