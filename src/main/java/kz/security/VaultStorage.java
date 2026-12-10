package kz.security;

import javax.crypto.SecretKey;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

public class VaultStorage {

    private final CryptoService cryptoService;

    public VaultStorage(CryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    public void save(Path filePath, char[] masterPassword, List<PasswordEntry> entries)
            throws IOException, GeneralSecurityException {
        String serialized = serialize(entries);

        byte[] salt = cryptoService.generateSalt();
        byte[] iv = cryptoService.generateIv();
        SecretKey key = cryptoService.deriveKey(masterPassword, salt);
        byte[] cipherText = cryptoService.encrypt(serialized, key, iv);

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        outputStream.write(salt);
        outputStream.write(iv);
        outputStream.write(cipherText);

        Files.write(filePath, outputStream.toByteArray());
    }

    public List<PasswordEntry> load(Path filePath, char[] masterPassword)
            throws IOException, GeneralSecurityException {
        byte[] fileBytes = Files.readAllBytes(filePath);
        int headerLength = CryptoService.SALT_LENGTH_BYTES + CryptoService.IV_LENGTH_BYTES;

        if (fileBytes.length < headerLength) {
            throw new IllegalArgumentException("Файл бүлінген немесе форматы қате!");
        }

        byte[] salt = Arrays.copyOfRange(fileBytes, 0, CryptoService.SALT_LENGTH_BYTES);
        byte[] iv = Arrays.copyOfRange(fileBytes, CryptoService.SALT_LENGTH_BYTES, headerLength);
        byte[] cipherText = Arrays.copyOfRange(fileBytes, headerLength, fileBytes.length);

        SecretKey key = cryptoService.deriveKey(masterPassword, salt);
        String decrypted = cryptoService.decrypt(cipherText, key, iv);

        return deserialize(decrypted);
    }

    private String serialize(List<PasswordEntry> entries) {
        StringBuilder sb = new StringBuilder();
        for (PasswordEntry entry : entries) {
            String s = encode(entry.getService());
            String u = encode(entry.getUsername());
            String p = encode(entry.getPassword());
            sb.append(s).append(":").append(u).append(":").append(p).append("\n");
        }
        return sb.toString();
    }

    private List<PasswordEntry> deserialize(String data) {
        List<PasswordEntry> entries = new ArrayList<>();
        if (data == null || data.isBlank()) {
            return entries;
        }
        String[] lines = data.split("\n");
        for (String line : lines) {
            if (line.isBlank()) continue;
            String[] parts = line.split(":", 3);
            if (parts.length == 3) {
                entries.add(new PasswordEntry(
                        decode(parts[0]),
                        decode(parts[1]),
                        decode(parts[2])
                ));
            }
        }
        return entries;
    }

    private String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes());
    }

    private String decode(String encoded) {
        return new String(Base64.getDecoder().decode(encoded));
    }
}
