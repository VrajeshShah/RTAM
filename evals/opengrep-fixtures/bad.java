import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import javax.script.ScriptEngine;

public class Bad {
    public void run(InputStream in, ScriptEngine engine, String code) throws Exception {
        new ObjectInputStream(in);
        engine.eval(code);
        MessageDigest.getInstance("MD5");
    }

    public void checkServerTrusted(Object[] chain, String authType) {
    }
}
