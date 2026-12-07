package clipboard;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import util.SecretWiper;

/**
 * Clipboard implementation for Wayland sessions using {@code wl-copy}.
 *
 * <p>The secret is written to the child process's standard input, never passed
 * as a command-line argument. A daemon scheduler clears the clipboard after a
 * short delay, and {@link #close()} clears it immediately when the CLI exits.</p>
 */
public final class WaylandClipboard implements Clipboard {

    static final long CLEAR_DELAY_SECONDS = 20;
    private static final long PROCESS_WAIT_SECONDS = 2;

    private final ScheduledExecutorService scheduler;
    private ScheduledFuture<?> clearTask;
    private String wlCopy;
    private boolean copied;
    private boolean closed;

    public WaylandClipboard() {
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, "password-clipboard-clear");
            thread.setDaemon(true);
            return thread;
        };
        scheduler = Executors.newSingleThreadScheduledExecutor(factory);
    }

    @Override
    public synchronized void copy(char[] secret) throws IOException {
        if (closed) {
            SecretWiper.wipe(secret);
            throw new IOException("Clipboard service is closed");
        }
        if (secret == null || secret.length == 0) {
            SecretWiper.wipe(secret);
            throw new IOException("No password to copy");
        }

        byte[] bytes = null;
        try {
            String executable = resolveWlCopy();
            bytes = encodeUtf8(secret);

            Process process = new ProcessBuilder(executable)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write(bytes);
                stdin.flush();
            }
            // The secret is no longer needed locally once stdin is closed.
            SecretWiper.wipe(secret);

            // wl-copy normally forks and returns quickly. If it is still alive
            // it is serving the selection in the foreground; leave it running.
            if (process.waitFor(PROCESS_WAIT_SECONDS, TimeUnit.SECONDS)
                    && process.exitValue() != 0) {
                throw new IOException("wl-copy exited with status " + process.exitValue());
            }

            wlCopy = executable;
            copied = true;
            scheduleClear();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while copying to clipboard", e);
        } catch (IOException e) {
            throw new IOException("Could not copy password to Wayland clipboard: "
                    + e.getMessage(), e);
        } finally {
            SecretWiper.wipe(bytes);
            SecretWiper.wipe(secret);
        }
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        if (clearTask != null) {
            clearTask.cancel(false);
            clearTask = null;
        }
        clearNow();
        scheduler.shutdownNow();
    }

    private void scheduleClear() {
        if (clearTask != null) {
            clearTask.cancel(false);
        }
        clearTask = scheduler.schedule(this::clearNow, CLEAR_DELAY_SECONDS, TimeUnit.SECONDS);
    }

    private synchronized void clearNow() {
        if (!copied || wlCopy == null) {
            return;
        }
        copied = false;
        try {
            Process process = new ProcessBuilder(wlCopy, "--clear")
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            if (!process.waitFor(PROCESS_WAIT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
            // Best effort: the session may already be gone.
        }
    }

    private static String resolveWlCopy() throws IOException {
        String display = System.getenv("WAYLAND_DISPLAY");
        if (display == null || display.isBlank()) {
            throw new IOException(
                    "Wayland clipboard unavailable: WAYLAND_DISPLAY is not set");
        }

        String path = System.getenv("PATH");
        if (path != null) {
            for (String directory : path.split(File.pathSeparator)) {
                if (directory.isBlank()) {
                    continue;
                }
                try {
                    Path candidate = Path.of(directory, "wl-copy");
                    if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                        return candidate.toString();
                    }
                } catch (InvalidPathException ignored) {
                    // Ignore malformed PATH entries.
                }
            }
        }
        throw new IOException("Wayland clipboard unavailable: wl-copy not found in PATH");
    }

    private static byte[] encodeUtf8(char[] secret) throws IOException {
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .encode(CharBuffer.wrap(secret));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            if (encoded.hasArray()) {
                SecretWiper.wipe(encoded.array());
            }
            return bytes;
        } catch (CharacterCodingException e) {
            throw new IOException("Could not encode password as UTF-8", e);
        }
    }
}
