package cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import clipboard.Clipboard;
import clipboard.WaylandClipboard;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import model.Gestor;
import util.SecretWiper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {

    private static final String MASTER_PASSWORD = "Master-Pass-123!";

    private RecordingClipboard clipboard;

    @BeforeEach
    void forceFallbackInput() {
        Main.setConsoleEnabled(false);
        clipboard = new RecordingClipboard();
        Main.setClipboardFactory(() -> clipboard);
    }

    @AfterEach
    void lockVault() {
        Main.setClipboardFactory(WaylandClipboard::new);
        Gestor.getInstancia().lock();
    }

    @Test
    void fullLifecyclePersistsAcrossRestarts(@TempDir Path dir) throws Exception {
        Path vault = dir.resolve("boveda.json");

        Result registration = runCli(vault,
                "alice",
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                "1",
                "github",
                "alice",
                "work account",
                "n",
                "s3cret",
                "5");
        assertEquals(0, registration.exitCode(), registration.stderr());
        assertTrue(registration.stdout().contains("Vault created"));
        assertTrue(registration.stdout().contains("Credential added and saved"));
        assertTrue(Files.exists(vault), "the vault must be written on first run");

        Result listing = runCli(vault,
                MASTER_PASSWORD,
                "2",
                "5");
        assertEquals(0, listing.exitCode(), listing.stderr());
        assertTrue(listing.stdout().contains("Vault unlocked"));
        assertTrue(listing.stdout().contains("github"));
        assertTrue(listing.stdout().contains("work account"));
        assertFalse(listing.stdout().contains("s3cret"),
                "listing must never reveal stored passwords");

        Result viewing = runCli(vault,
                MASTER_PASSWORD,
                "3",
                "1",
                "0");
        assertEquals(0, viewing.exitCode(), viewing.stderr());
        assertFalse(viewing.stdout().contains("s3cret"),
                "viewing must not print the password");
        assertTrue(viewing.stdout().contains("Password copied to clipboard"));
        assertTrue(clipboard.copied.contains("s3cret"));

        // The credential survives a further restart unchanged.
        Result relisting = runCli(vault,
                MASTER_PASSWORD,
                "2",
                "0");
        assertEquals(0, relisting.exitCode(), relisting.stderr());
        assertTrue(relisting.stdout().contains("github"));
    }

    @Test
    void rejectsWrongMasterPasswordWithoutUnlocking(@TempDir Path dir) throws Exception {
        Path vault = dir.resolve("boveda.json");

        Result registration = runCli(vault,
                "alice",
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                "5");
        assertEquals(0, registration.exitCode(), registration.stderr());

        Result rejected = runCli(vault,
                "wrong-password",
                "wrong-password",
                "wrong-password");
        assertEquals(2, rejected.exitCode());
        assertTrue(rejected.stderr().contains("Too many failed login attempts"));
        assertTrue(Gestor.getInstancia().isLocked());
    }

    @Test
    void changesMasterPasswordThroughMenu(@TempDir Path dir) throws Exception {
        Path vault = dir.resolve("boveda.json");
        String newPassword = "New-Master-Pass-456!";

        Result registration = runCli(vault,
                "alice",
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                "1",
                "mail",
                "alice@example.com",
                "personal",
                "n",
                "hunter2",
                "4",
                MASTER_PASSWORD,
                newPassword,
                newPassword,
                "5");
        assertEquals(0, registration.exitCode(), registration.stderr());
        assertTrue(registration.stdout().contains("Master password changed and vault saved"));

        Result oldPassword = runCli(vault,
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                MASTER_PASSWORD);
        assertEquals(2, oldPassword.exitCode());
        assertTrue(oldPassword.stderr().contains("Too many failed login attempts"));

        Result newPasswordRun = runCli(vault,
                newPassword,
                "3",
                "1",
                "0");
        assertEquals(0, newPasswordRun.exitCode(), newPasswordRun.stderr());
        assertFalse(newPasswordRun.stdout().contains("hunter2"),
                "viewing must not print the password");
        assertTrue(newPasswordRun.stdout().contains("Password copied to clipboard"));
        assertTrue(clipboard.copied.contains("hunter2"));
    }

    @Test
    void generatedPasswordIsCopiedWithoutBeingPrinted(@TempDir Path dir) throws Exception {
        Path vault = dir.resolve("boveda.json");
        assertEquals(0, runCli(vault,
                "alice",
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                "5").exitCode());

        Result added = runCli(vault,
                MASTER_PASSWORD,
                "1",
                "github",
                "alice",
                "work account",
                "y",
                "5");

        assertEquals(0, added.exitCode(), added.stderr());
        assertTrue(added.stdout().contains("Credential added and saved"));
        assertTrue(added.stdout().contains("Password copied to clipboard"));
        assertFalse(added.stdout().contains("Generated password"));
        assertEquals(1, clipboard.copied.size());
        String generated = clipboard.copied.get(0);
        assertEquals(18, generated.length());
        assertEquals('-', generated.charAt(4));
        assertEquals('-', generated.charAt(9));
        assertEquals('-', generated.charAt(14));
    }

    @Test
    void clipboardFailureNeverFallsBackToPlaintext(@TempDir Path dir) throws Exception {
        Path vault = dir.resolve("boveda.json");
        assertEquals(0, runCli(vault,
                "alice",
                MASTER_PASSWORD,
                MASTER_PASSWORD,
                "1",
                "github",
                "alice",
                "work account",
                "n",
                "s3cret",
                "5").exitCode());

        Main.setClipboardFactory(FailingClipboard::new);
        Result viewing = runCli(vault,
                MASTER_PASSWORD,
                "3",
                "1",
                "0");

        assertEquals(0, viewing.exitCode(), viewing.stderr());
        assertFalse(viewing.stdout().contains("s3cret"));
        assertFalse(viewing.stderr().contains("s3cret"));
        assertTrue(viewing.stderr().contains("Clipboard error"));
    }

    private static Result runCli(Path vault, String... lines) {
        StringBuilder input = new StringBuilder();
        for (String line : lines) {
            input.append(line).append(System.lineSeparator());
        }

        InputStream originalIn = System.in;
        PrintStream originalOut = System.out;
        PrintStream originalErr = System.err;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();

        try {
            System.setIn(new ByteArrayInputStream(
                    input.toString().getBytes(StandardCharsets.UTF_8)));
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));

            int exitCode = Main.run(new String[]{vault.toString()});
            return new Result(exitCode,
                    out.toString(StandardCharsets.UTF_8),
                    err.toString(StandardCharsets.UTF_8));
        } finally {
            System.setIn(originalIn);
            System.setOut(originalOut);
            System.setErr(originalErr);
        }
    }

    private record Result(int exitCode, String stdout, String stderr) {
    }

    private static final class FailingClipboard implements Clipboard {

        @Override
        public void copy(char[] secret) throws IOException {
            SecretWiper.wipe(secret);
            throw new IOException("Wayland clipboard unavailable");
        }

        @Override
        public void close() {
            // Nothing to release in the test implementation.
        }
    }

    private static final class RecordingClipboard implements Clipboard {

        private final List<String> copied = new ArrayList<>();

        @Override
        public void copy(char[] secret) {
            copied.add(new String(secret));
            SecretWiper.wipe(secret);
        }

        @Override
        public void close() {
            // Nothing to release in the test implementation.
        }
    }
}
