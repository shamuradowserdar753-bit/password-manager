package kz.security;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

public class VaultManager {

    private final List<PasswordEntry> entries;
    private static final String CHAR_POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+";
    private final SecureRandom random = new SecureRandom();

    public VaultManager() {
        this.entries = new ArrayList<>();
    }

    public VaultManager(List<PasswordEntry> initialEntries) {
        this.entries = new ArrayList<>(initialEntries);
    }

    public void addEntry(String service, String username, String password) {
        entries.add(new PasswordEntry(service, username, password));
    }

    public List<PasswordEntry> getAllEntries() {
        return Collections.unmodifiableList(entries);
    }

    public Optional<PasswordEntry> findByService(String service) {
        return entries.stream()
                .filter(e -> e.getService().equalsIgnoreCase(service))
                .findFirst();
    }

    public boolean updatePassword(String service, String newPassword) {
        Optional<PasswordEntry> entry = findByService(service);
        if (entry.isPresent()) {
            entry.get().setPassword(newPassword);
            return true;
        }
        return false;
    }

    public boolean deleteEntry(String service) {
        return entries.removeIf(e -> e.getService().equalsIgnoreCase(service));
    }

    public String generateStrongPassword(int length) {
        if (length < 8) {
            throw new IllegalArgumentException("Пароль ұзындығы кемінде 8 символ болуы керек!");
        }
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(CHAR_POOL.charAt(random.nextInt(CHAR_POOL.length())));
        }
        return sb.toString();
    }
}

