import javax.servlet.*;
import javax.servlet.http.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class ApplicationLayer implements Filter {
    private static final SecureRandom RAND = new SecureRandom();
    private static final String CSRF = "X-CSRF-Token";
    private final Map<String, Long> lastRequest = new ConcurrentHashMap<>(); // simple rate limiter

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest r = (HttpServletRequest) req;
        HttpServletResponse s = (HttpServletResponse) res;

        // 1. Rate limiting (1 request / second per client)
        String ip = r.getRemoteAddr();
        long now = System.currentTimeMillis();
        if (now - lastRequest.getOrDefault(ip, 0L) < 1000) {
            s.sendError(429, "Too many requests");
            return;
        }
        lastRequest.put(ip, now);

        // 2. Security headers
        s.setHeader("Content-Security-Policy", "default-src 'self'");
        s.setHeader("X-Content-Type-Options", "nosniff");
        s.setHeader("X-Frame-Options", "DENY");
        s.setHeader("Strict-Transport-Security", "max-age=31536000");

        // 3. CSRF token check for POST/PUT/DELETE
        HttpSession session = r.getSession(true);
        if (session.getAttribute("csrf") == null) {
            session.setAttribute("csrf", genToken());
        }
        if (Arrays.asList("POST","PUT","DELETE").contains(r.getMethod())) {
            String sent = r.getHeader(CSRF);
            if (!Objects.equals(sent, session.getAttribute("csrf"))) {
                s.sendError(403, "Bad CSRF token");
                return;
            }
        }

        // 4. Input validation (simple: block <script> tags)
        for (Map.Entry<String, String[]> e : r.getParameterMap().entrySet()) {
            for (String v : e.getValue()) {
                if (v != null && v.toLowerCase().contains("<script")) {
                    s.sendError(400, "Invalid input");
                    return;
                }
            }
        }

        chain.doFilter(req, res);
    }

    private String genToken() {
        byte[] b = new byte[16];
        RAND.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
