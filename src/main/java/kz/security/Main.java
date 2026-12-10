package kz.security;

import javax.crypto.AEADBadTagException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Scanner;

public class Main {

    private static final Path VAULT_PATH = Path.of("vault.dat");

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        CryptoService cryptoService = new CryptoService();
        VaultStorage storage = new VaultStorage(cryptoService);
        VaultManager manager;
        char[] masterPassword;

        System.out.println("=== AES-256-GCM ПАРОЛЬ МЕНЕДЖЕРІ ===");

        try {
            if (Files.exists(VAULT_PATH)) {
                System.out.print("Master-парольді енгізіңіз: ");
                masterPassword = scanner.nextLine().toCharArray();
                List<PasswordEntry> loaded = storage.load(VAULT_PATH, masterPassword);
                manager = new VaultManager(loaded);
                System.out.println("Қойма сәтті ашылды! Жазбалар саны: " + loaded.size());
            } else {
                System.out.print("Жаңа қойма құру үшін Master-пароль ойлап табыңыз: ");
                String rawMaster = scanner.nextLine();
                masterPassword = rawMaster.toCharArray();
                manager = new VaultManager();
                System.out.println("Master-пароль сенімділігі: " + manager.checkPasswordStrength(rawMaster));
                storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                System.out.println("Жаңа шифрланған қойма (vault.dat) құрылды!");
            }
        } catch (AEADBadTagException e) {
            System.out.println("ҚАТЕ: Master-пароль дұрыс емес немесе файл бүлінген!");
            return;
        } catch (Exception e) {
            System.out.println("Қате орын алды: " + e.getMessage());
            return;
        }

        boolean running = true;
        while (running) {
            printMenu();
            System.out.print("Таңдауыңыз: ");
            String choice = scanner.nextLine();

            try {
                switch (choice) {
                    case "1" -> {
                        System.out.print("Сервис атауы (мысалы, GitHub): ");
                        String service = scanner.nextLine();
                        System.out.print("Логин / Email: ");
                        String username = scanner.nextLine();
                        System.out.print("Пароль (немесе бос қалдырсаңыз автоматты генерацияланады): ");
                        String password = scanner.nextLine();
                        if (password.isBlank()) {
                            password = manager.generateStrongPassword(16);
                            System.out.println("Жасалған пароль: " + password);
                        }
                        System.out.println("Пароль сенімділігі: " + manager.checkPasswordStrength(password));
                        manager.addEntry(service, username, password);
                        storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                        System.out.println("Жазба шифрланып сақталды!");
                    }
                    case "2" -> {
                        List<PasswordEntry> all = manager.getAllEntries();
                        if (all.isEmpty()) {
                            System.out.println("Қойма бос.");
                        } else {
                            System.out.println("\n--- Сақталған сервистер ---");
                            for (PasswordEntry entry : all) {
                                System.out.println("• " + entry.getService() + " (" + entry.getUsername() + ")");
                            }
                        }
                    }
                    case "3" -> {
                        System.out.print("Ізделетін сервис атауы: ");
                        String search = scanner.nextLine();
                        Optional<PasswordEntry> found = manager.findByService(search);
                        if (found.isPresent()) {
                            PasswordEntry entry = found.get();
                            System.out.println("Сервис: " + entry.getService());
                            System.out.println("Логин:  " + entry.getUsername());
                            System.out.println("Пароль: " + entry.getPassword());
                        } else {
                            System.out.println("Мұндай сервис табылмады.");
                        }
                    }
                    case "4" -> {
                        System.out.print("Паролін жаңартатын сервис атауы: ");
                        String service = scanner.nextLine();
                        System.out.print("Жаңа пароль: ");
                        String newPass = scanner.nextLine();
                        if (manager.updatePassword(service, newPass)) {
                            System.out.println("Жаңа пароль сенімділігі: " + manager.checkPasswordStrength(newPass));
                            storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                            System.out.println("Пароль жаңартылды!");
                        } else {
                            System.out.println("Сервис табылмады.");
                        }
                    }
                    case "5" -> {
                        System.out.print("Өшіретін сервис атауы: ");
                        String delService = scanner.nextLine();
                        if (manager.deleteEntry(delService)) {
                            storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                            System.out.println("Жазба өшірілді!");
                        } else {
                            System.out.println("Сервис табылмады.");
                        }
                    }
                    case "6" -> {
                        System.out.println("Кездейсоқ күшті пароль: " + manager.generateStrongPassword(16));
                    }
                    case "7" -> {
                        System.out.print("Жаңа Master-парольді енгізіңіз: ");
                        String rawNewMaster = scanner.nextLine();
                        if (rawNewMaster.length() < 6) {
                            System.out.println("Қате: Master-пароль тым қысқа (кемінде 6 символ)!");
                        } else {
                            System.out.println("Жаңа Master-пароль сенімділігі: " + manager.checkPasswordStrength(rawNewMaster));
                            masterPassword = rawNewMaster.toCharArray();
                            storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                            System.out.println("Master-пароль сәтті ауыстырылды және қойма қайта шифрланды!");
                        }
                    }
                    case "0" -> {
                        storage.save(VAULT_PATH, masterPassword, manager.getAllEntries());
                        System.out.println("Деректер сақталды. Бағдарлама аяқталды.");
                        running = false;
                    }
                    default -> System.out.println("Қате таңдау! 0-7 аралығында сан енгізіңіз.");
                }
            } catch (Exception e) {
                System.out.println("Операция қатесі: " + e.getMessage());
            }
        }
    }

    private static void printMenu() {
        System.out.println("\n--- МӘЗІР ---");
        System.out.println("1. Жаңа пароль қосу");
        System.out.println("2. Барлық сервистер тізімін көру");
        System.out.println("3. Сервис бойынша парольді ашу");
        System.out.println("4. Парольді жаңарту");
        System.out.println("5. Жазбаны өшіру");
        System.out.println("6. Кездейсоқ күшті пароль генерациялау");
        System.out.println("7. Master-парольді ауыстыру");
        System.out.println("0. Сақтап шығу");
    }
}
