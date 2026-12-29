import java.security.MessageDigest;

public class Good {
    public void run() throws Exception {
        MessageDigest.getInstance("SHA-256");
    }

    public void checkServerTrusted(Object[] chain, String authType) throws Exception {
        if (chain == null) {
            throw new IllegalArgumentException("empty");
        }
    }
}
