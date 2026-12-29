import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class Good {
    public void run(Connection conn, String code) throws Exception {
        MessageDigest.getInstance("SHA-256");
        PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE name = ?");
        ps.setString(1, code);
        ps.executeQuery();
    }

    public void checkServerTrusted(Object[] chain, String authType) throws Exception {
        if (chain == null) {
            throw new IllegalArgumentException("empty");
        }
    }
}
