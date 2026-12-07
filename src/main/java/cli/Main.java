package cli;

import clipboard.Clipboard;
import clipboard.WaylandClipboard;
import java.io.Console;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Scanner;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import model.Credential;
import model.Gestor;
import storage.PersistenciaBoveda;
import storage.VaultFile;
import util.GeneradorDeContraseñas;
import util.SecretWiper;

/**
 * Interactive single-user CLI for the password manager.
 *
 * <p>Passwords are read with {@link Console#readPassword()} when a terminal is
 * available, falling back to a line-based {@link Scanner} for IDEs/pipes.
 * Secrets are held as {@code char[]} and wiped after use.</p>
 */
public final class Main {

    private static final int MAX_LOGIN_ATTEMPTS = 3;

    private static Scanner fallbackScanner;
    private static boolean consoleEnabled = true;
    private static Supplier<Clipboard> clipboardFactory = WaylandClipboard::new;
    private static volatile Clipboard activeClipboard;
    private static final AtomicBoolean SHUTDOWN_HOOK_REGISTERED = new AtomicBoolean();

    private Main() {
        throw new AssertionError("No instances.");
    }

    public static void main(String[] args) {
        int code = run(args);
        if (code != 0) {
            System.exit(code);
        }
    }

    /**
     * Runs the CLI without calling {@link System#exit(int)} (testable entry point).
     *
     * @param args optional vault path; defaults to {@code boveda.json}
     * @return process-style exit code
     */
    public static int run(String[] args) {
        PasswordManagerApp.registerSecurityProvider();

        Path vaultPath = args.length > 0
                ? Path.of(args[0])
                : Path.of(PersistenciaBoveda.DEFAULT_FILE_NAME);
        fallbackScanner = new Scanner(System.in);
        Gestor gestor = Gestor.getInstancia();
        Clipboard clipboard = clipboardFactory.get();
        activeClipboard = clipboard;
        registerShutdownHook();

        try {
            gestor.lock();
            if (Files.exists(vaultPath)) {
                login(vaultPath);
            } else {
                register(vaultPath);
            }
            menu(clipboard);
            return 0;
        } catch (SecurityException e) {
            System.err.println("Security error: " + e.getMessage());
            return 2;
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        } finally {
            activeClipboard = null;
            try {
                clipboard.close();
            } finally {
                gestor.lock();
                fallbackScanner = null;
            }
        }
    }

    /** Test hook: force the Scanner fallback even if a console is attached. */
    static void setConsoleEnabled(boolean enabled) {
        consoleEnabled = enabled;
    }

    /** Test hook: replace the Wayland clipboard implementation. */
    static void setClipboardFactory(Supplier<Clipboard> factory) {
        clipboardFactory = Objects.requireNonNull(factory, "factory");
    }

    private static void registerShutdownHook() {
        if (SHUTDOWN_HOOK_REGISTERED.compareAndSet(false, true)) {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    Clipboard clipboard = activeClipboard;
                    if (clipboard != null) {
                        clipboard.close();
                    }
                    Gestor.getInstancia().lock();
                } catch (RuntimeException ignored) {
                    // Best effort during shutdown; never print secret material.
                }
            }, "password-manager-shutdown"));
        }
    }

    private static void register(Path vaultPath) throws Exception {
        System.out.println("No vault found. First-run registration.");

        String username = readLine("Username: ");
        if (username == null || username.isBlank()) {
            throw new SecurityException("Username is required");
        }

        char[] password = readPassword("Master password: ");
        char[] confirm = readPassword("Confirm master password: ");
        try {
            if (password == null || password.length == 0) {
                throw new SecurityException("Master password cannot be empty");
            }
            if (confirm == null || !Arrays.equals(password, confirm)) {
                throw new SecurityException("Passwords do not match");
            }

            Gestor.getInstancia().inicializar(vaultPath, username.trim(), password);
            System.out.println("Vault created: " + vaultPath.toAbsolutePath());
        } finally {
            SecretWiper.wipe(password);
            SecretWiper.wipe(confirm);
        }
    }

    private static void login(Path vaultPath) throws Exception {
        // Verify the Ed25519 signature before asking for the password.
        VaultFile file = PersistenciaBoveda.read(vaultPath);

        for (int attempt = 1; attempt <= MAX_LOGIN_ATTEMPTS; attempt++) {
            char[] password = readPassword("Master password: ");
            try {
                if (password == null || password.length == 0) {
                    System.err.println("Password cannot be empty.");
                    continue;
                }
                Gestor.getInstancia().desbloquear(file, vaultPath, password);
                System.out.println("Vault unlocked.");
                return;
            } catch (SecurityException e) {
                System.err.println("Invalid master password ("
                        + attempt + "/" + MAX_LOGIN_ATTEMPTS + ").");
            } finally {
                SecretWiper.wipe(password);
            }
        }
        throw new SecurityException("Too many failed login attempts");
    }

    private static void menu(Clipboard clipboard) throws Exception {
        while (true) {
            printMenu();
            String choice = readLine("Option: ");
            if (choice == null) {
                System.out.println();
                System.out.println("End of input.");
                return;
            }

            switch (choice.trim()) {
                case "1" -> addCredential(clipboard);
                case "2" -> listCredentials();
                case "3" -> viewCredential(clipboard);
                case "4" -> changeMasterPassword();
                case "5" -> {
                    Gestor.getInstancia().guardar();
                    System.out.println("Saved. Exiting.");
                    return;
                }
                case "0" -> {
                    System.out.println("Exiting without saving.");
                    return;
                }
                default -> System.out.println("Unknown option.");
            }
        }
    }

    private static void printMenu() {
        System.out.println();
        System.out.println("=== Password Manager ===");
        System.out.println("1. Add credential");
        System.out.println("2. List credentials");
        System.out.println("3. View credential details");
        System.out.println("4. Change master password");
        System.out.println("5. Save, wipe memory and exit");
        System.out.println("0. Exit without saving");
    }

    private static void addCredential(Clipboard clipboard) throws Exception {
        String servicio = readLine("Service: ");
        String usuario = readLine("Username/email: ");
        String notas = readLine("Notes: ");
        if (servicio == null || usuario == null || notas == null) {
            System.out.println("Input closed; credential not added.");
            return;
        }
        if (servicio.isBlank() || usuario.isBlank()) {
            System.out.println("Service and username are required.");
            return;
        }

        String generate = readLine("Generate a password? (y/N): ");
        boolean generated = generate != null && generate.trim().equalsIgnoreCase("y");

        char[] password;
        if (generated) {
            password = GeneradorDeContraseñas.generarContraseña();
        } else {
            password = readPassword("Password: ");
        }

        try {
            if (password == null || password.length == 0) {
                System.out.println("Password cannot be empty; credential not added.");
                return;
            }
            Gestor gestor = Gestor.getInstancia();
            Credential credential = new Credential(
                    servicio.trim(), usuario.trim(), password, notas.trim());
            gestor.agregarCredencial(credential);
            gestor.guardar();
            System.out.println("Credential added and saved.");
            if (generated) {
                copyToClipboard(clipboard, credential.getContrasena());
            }
        } finally {
            SecretWiper.wipe(password);
        }
    }

    private static void copyToClipboard(Clipboard clipboard, char[] secret) {
        if (secret == null) {
            System.out.println("Password is cleared; nothing to copy.");
            return;
        }
        try {
            clipboard.copy(secret);
            System.out.println("Password copied to clipboard (clears in 20s).");
        } catch (IOException e) {
            System.err.println("Clipboard error: " + e.getMessage());
        } finally {
            SecretWiper.wipe(secret);
        }
    }

    private static void listCredentials() {
        List<Credential> credentials = Gestor.getInstancia().getCredenciales();
        if (credentials.isEmpty()) {
            System.out.println("No credentials stored.");
            return;
        }
        for (int i = 0; i < credentials.size(); i++) {
            Credential credential = credentials.get(i);
            System.out.printf("%d. %s | %s | %s%n",
                    i + 1,
                    credential.getServicio(),
                    credential.getNombreUsuario(),
                    credential.getNotas());
        }
    }

    private static void viewCredential(Clipboard clipboard) {
        List<Credential> credentials = Gestor.getInstancia().getCredenciales();
        if (credentials.isEmpty()) {
            System.out.println("No credentials stored.");
            return;
        }

        listCredentials();
        Integer index = readInt("Credential number: ");
        if (index == null) {
            return;
        }
        if (index < 1 || index > credentials.size()) {
            System.out.println("Invalid credential number.");
            return;
        }

        Credential credential = credentials.get(index - 1);
        System.out.println("Service: " + credential.getServicio());
        System.out.println("Username: " + credential.getNombreUsuario());
        System.out.println("Notes: " + credential.getNotas());

        copyToClipboard(clipboard, credential.getContrasena());
    }

    private static void changeMasterPassword() throws Exception {
        char[] current = readPassword("Current master password: ");
        char[] next = readPassword("New master password: ");
        char[] confirm = readPassword("Confirm new master password: ");
        try {
            if (current == null || next == null || confirm == null) {
                System.out.println("Input closed; password not changed.");
                return;
            }
            if (next.length == 0) {
                System.out.println("New password cannot be empty.");
                return;
            }
            if (!Arrays.equals(next, confirm)) {
                System.out.println("New passwords do not match.");
                return;
            }

            try {
                Gestor.getInstancia().cambiarContraseñaMaestra(current, next);
                System.out.println("Master password changed and vault saved.");
            } catch (SecurityException e) {
                System.out.println("Invalid current master password; nothing changed.");
            }
        } finally {
            SecretWiper.wipe(current);
            SecretWiper.wipe(next);
            SecretWiper.wipe(confirm);
        }
    }

    private static String readLine(String prompt) {
        Console console = consoleEnabled ? System.console() : null;
        if (console != null) {
            return console.readLine("%s", prompt);
        }
        System.out.print(prompt);
        if (fallbackScanner == null || !fallbackScanner.hasNextLine()) {
            return null;
        }
        return fallbackScanner.nextLine();
    }

    private static char[] readPassword(String prompt) {
        Console console = consoleEnabled ? System.console() : null;
        if (console != null) {
            return console.readPassword("%s", prompt);
        }
        System.out.print(prompt);
        if (fallbackScanner == null || !fallbackScanner.hasNextLine()) {
            return null;
        }
        return fallbackScanner.nextLine().toCharArray();
    }

    private static Integer readInt(String prompt) {
        while (true) {
            String line = readLine(prompt);
            if (line == null) {
                return null;
            }
            try {
                return Integer.parseInt(line.trim());
            } catch (NumberFormatException e) {
                System.out.println("Please enter a number.");
            }
        }
    }
}
