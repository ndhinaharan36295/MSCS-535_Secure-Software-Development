import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class OneTimePad {
    private static final SecureRandom secureRandom = new SecureRandom();

    // XOR-based OTP on bytes (works for arbitrary data)
    public static byte[] otpEncrypt(byte[] plaintext, byte[] key) {
        if (key.length < plaintext.length) {
            throw new IllegalArgumentException("Key must be at least as long as plaintext for OTP");
        }
        byte[] out = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            out[i] = (byte) (plaintext[i] ^ key[i]);
        }
        return out;
    }

    public static byte[] generateRandomKey(int length) {
        byte[] key = new byte[length];
        secureRandom.nextBytes(key);
        return key;
    }

    public static void main(String[] args) {
        String plaintext = "MY NAME IS UNKNOWN";
        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);

        // Generate key (same length)
        byte[] key = generateRandomKey(plainBytes.length);

        // Encrypt
        byte[] ciphertext = otpEncrypt(plainBytes, key);

        // Encode to Base64 for display/storage
        String ctB64 = Base64.getEncoder().encodeToString(ciphertext);
        String keyB64 = Base64.getEncoder().encodeToString(key);

        System.out.println("--- One time Pad ---");
        System.out.println("Plaintext : " + plaintext);
        System.out.println("Ciphertext (Base64): " + ctB64);
        System.out.println("Key (Base64)       : " + keyB64);

        // Decrypt (XOR again with same key)
        byte[] decrypted = otpEncrypt(ciphertext, key);
        String decryptedText = new String(decrypted, StandardCharsets.UTF_8);
        System.out.println("Decrypted : " + decryptedText);
    }
}
