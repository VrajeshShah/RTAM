import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Statement;
import javax.net.ssl.HttpsURLConnection;
import javax.script.ScriptEngine;
import javax.xml.transform.TransformerFactory;

public class Bad {
    public void run(InputStream in, ScriptEngine engine, String code, Statement stmt, HttpsURLConnection conn) throws Exception {
        new ObjectInputStream(in);
        engine.eval(code);
        MessageDigest.getInstance("MD5");
        stmt.executeQuery(String.format("SELECT * FROM users WHERE name = '%s'", code));
        conn.setHostnameVerifier((h, s) -> true);
        TransformerFactory.newInstance();
    }

    public void checkServerTrusted(Object[] chain, String authType) {
    }
}
