package clipboard;

import java.io.IOException;

/**
 * Copies a secret to the session clipboard.
 *
 * <p>Implementations take ownership of the supplied buffer: it may be wiped
 * before {@link #copy(char[])} returns. Callers must not reuse it.</p>
 */
public interface Clipboard extends AutoCloseable {

    /**
     * Copies the secret to the clipboard.
     *
     * @param secret the secret to copy; wiped before this method returns
     * @throws IOException if the clipboard is unavailable or the copy fails
     */
    void copy(char[] secret) throws IOException;

    /** Releases resources and clears any clipboard content owned by this instance. */
    @Override
    void close();
}
