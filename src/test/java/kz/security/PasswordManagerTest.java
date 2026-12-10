package kz.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class PasswordManagerTest {

    private CryptoService cryptoService;
    private VaultStorage storage;
    private VaultManager manager;

    @BeforeEach
    void setUp() {
        cryptoService = new CryptoService();
        storage = new VaultStorage(cryptoService);
        manager = new VaultManager();
    }

    @Test
    void testGenerateSaltAndIvLengths() {
        byte[] salt = cryptoService.generateSalt();
        byte[] iv = cryptoService.generateIv();
        assertEquals(16, salt.length);
        assertEquals(12, iv.length);
    }

    @Test
    void testDeriveKeyDeterministicWithSameSalt() throws Exception {
        char[] password = "MasterPassword123!".toCharArray();
        byte[] salt = cryptoService.generateSalt();

        SecretKey key1 = cryptoService.deriveKey(password, salt);
        SecretKey key2 = cryptoService.deriveKey(password, salt);

        assertArrayEquals(key1.getEncoded(), key2.getEncoded());
    }

    @Test
    void testDeriveKeyDifferentWithDifferentSalt() throws Exception {
        char[] password = "MasterPassword123!".toCharArray();
        SecretKey key1 = cryptoService.deriveKey(password, cryptoService.generateSalt());
        SecretKey key2 = cryptoService.deriveKey(password, cryptoService.generateSalt());

        assertFalse(java.util.Arrays.equals(key1.getEncoded(), key2.getEncoded()));
    }

    @Test
    void testEncryptAndDecryptSuccess() throws Exception {
        char[] password = "StrongMasterPassword".toCharArray();
        byte[] salt = cryptoService.generateSalt();
        byte[] iv = cryptoService.generateIv();
        SecretKey key = cryptoService.deriveKey(password, salt);

        String original = "Құпия деректер: github_token_12345";
        byte[] encrypted = cryptoService.encrypt(original, key, iv);
        String decrypted = cryptoService.decrypt(encrypted, key, iv);

        assertEquals(original, decrypted);
    }

    @Test
    void testDecryptFailsWithWrongPassword() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        byte[] iv = cryptoService.generateIv();
        SecretKey rightKey = cryptoService.deriveKey("RightPass123".toCharArray(), salt);
        SecretKey wrongKey = cryptoService.deriveKey("WrongPass123".toCharArray(), salt);

        byte[] encrypted = cryptoService.encrypt("SecretData", rightKey, iv);

        assertThrows(AEADBadTagException.class, () -> cryptoService.decrypt(encrypted, wrongKey, iv));
    }

    @Test
    void testDecryptFailsWhenCiphertextTampered() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        byte[] iv = cryptoService.generateIv();
        SecretKey key = cryptoService.deriveKey("MasterPass".toCharArray(), salt);

        byte[] encrypted = cryptoService.encrypt("IntegrityCheck", key, iv);
        encrypted[encrypted.length - 1] ^= 0x01; // 1 битті өзгерту

        assertThrows(AEADBadTagException.class, () -> cryptoService.decrypt(encrypted, key, iv));
    }

    @Test
    void testVaultSaveAndLoad(@TempDir Path tempDir) throws Exception {
        Path vaultFile = tempDir.resolve("test_vault.dat");
        char[] master = "MySecretMaster!".toCharArray();

        manager.addEntry("GitHub", "sardarbek", "gh_pass_99");
        manager.addEntry("Gmail", "sardarbek@mail.com", "mail_pass_11");

        storage.save(vaultFile, master, manager.getAllEntries());
        List<PasswordEntry> loaded = storage.load(vaultFile, master);

        assertEquals(2, loaded.size());
        assertEquals("gh_pass_99", loaded.get(0).getPassword());
        assertEquals("mail_pass_11", loaded.get(1).getPassword());
    }

    @Test
    void testVaultLoadWithWrongMasterPassword(@TempDir Path tempDir) throws Exception {
        Path vaultFile = tempDir.resolve("test_vault.dat");
        manager.addEntry("Telegram", "+77001112233", "tg_secret");

        storage.save(vaultFile, "CorrectMaster".toCharArray(), manager.getAllEntries());

        assertThrows(AEADBadTagException.class, () ->
                storage.load(vaultFile, "IncorrectMaster".toCharArray()));
    }

    @Test
    void testVaultLoadCorruptedFile(@TempDir Path tempDir) throws Exception {
        Path corruptedFile = tempDir.resolve("corrupted.dat");
        Files.write(corruptedFile, new byte[]{1, 2, 3, 4});

        assertThrows(IllegalArgumentException.class, () ->
                storage.load(corruptedFile, "AnyPass".toCharArray()));
    }

    @Test
    void testAddAndFindEntry() {
        manager.addEntry("Instagram", "sardar_dev", "insta123");
        Optional<PasswordEntry> found = manager.findByService("instagram");

        assertTrue(found.isPresent());
        assertEquals("sardar_dev", found.get().getUsername());
        assertEquals("insta123", found.get().getPassword());
    }

    @Test
    void testUpdateAndDeleteEntry() {
        manager.addEntry("Steam", "gamer_kz", "oldPass");
        assertTrue(manager.updatePassword("Steam", "newPass"));
        assertEquals("newPass", manager.findByService("Steam").get().getPassword());

        assertTrue(manager.deleteEntry("Steam"));
        assertTrue(manager.findByService("Steam").isEmpty());
    }

    @Test
    void testGenerateStrongPassword() {
        String generated = manager.generateStrongPassword(16);
        assertEquals(16, generated.length());
        assertThrows(IllegalArgumentException.class, () -> manager.generateStrongPassword(5));
    }

    @Test
    void testCheckPasswordStrength() {
        assertTrue(manager.checkPasswordStrength("12345").startsWith("ӘЛСІЗ"));
        assertEquals("ОРТАША", manager.checkPasswordStrength("Password123"));
        assertEquals("ӨТЕ КҮШТІ", manager.checkPasswordStrength("Str0ng!Pass#2026"));
    }

    @Test
    void testMasterPasswordChangeReEncryption(@TempDir Path tempDir) throws Exception {
        Path vaultFile = tempDir.resolve("rotate_vault.dat");
        char[] oldMaster = "OldMaster123!".toCharArray();
        char[] newMaster = "NewMaster456!".toCharArray();

        manager.addEntry("GitHub", "sardarbek", "secret_token");
        storage.save(vaultFile, oldMaster, manager.getAllEntries());

        List<PasswordEntry> loaded = storage.load(vaultFile, oldMaster);
        storage.save(vaultFile, newMaster, loaded);

        assertThrows(AEADBadTagException.class, () -> storage.load(vaultFile, oldMaster));
        assertEquals("secret_token", storage.load(vaultFile, newMaster).get(0).getPassword());
    }
}
