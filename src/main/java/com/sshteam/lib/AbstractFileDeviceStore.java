package com.sshteam.lib;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.SerializationFeature;

/**
 * Reusable file-backed {@link DeviceStore} base implementation.
 *
 * <p>This class centralizes server directory layout, JSON persistence, and token
 * prefix compatibility behavior. Implementations choose the storage root path and
 * provide encryption strategy through {@link DeviceStoreEncryption}.</p>
 */
public abstract class AbstractFileDeviceStore implements DeviceStore {

    protected static final String DEFAULTS_FILE = "defaults.json";
    protected static final String CONFIG_FILE = "config.json";
    protected static final String DPOP_KEY_FILE = "dpop-key.enc";
    protected static final String ENC_PREFIX = "enc::";

    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
        PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
        PosixFilePermissions.fromString("rw-------");
    private static final FileAttribute<Set<PosixFilePermission>> DIRECTORY_ATTRIBUTE =
        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS);
    private static final FileAttribute<Set<PosixFilePermission>> FILE_ATTRIBUTE =
        PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS);

    private final Path baseDir;
    private final Path secureBaseDir;
    private final DeviceStoreEncryption encryption;
    private final ObjectMapper mapper;

    protected AbstractFileDeviceStore(Path baseDir, DeviceStoreEncryption encryption) {
        this.baseDir = Objects.requireNonNull(baseDir, "baseDir cannot be null");
        this.secureBaseDir = baseDir.toAbsolutePath().normalize();
        this.encryption = Objects.requireNonNull(encryption, "encryption cannot be null");
        this.mapper = JsonMapper.builder()
            .enable(SerializationFeature.INDENT_OUTPUT)
            .build();
    }

    protected final Path baseDir() {
        return baseDir;
    }

    @Override
    public void initServer(String serverUrl) throws IOException {
        try (VerifiedDirectory base = openBaseDirectory(true);
             VerifiedDirectory ignored = openServerDirectory(base, serverUrl, true)) {
            // Opening verifies that both directories are private and anchored.
        }
    }

    @Override
    public void saveCredentials(DeviceCredentials credentials) throws Exception {
        StoredCredentials stored = new StoredCredentials(
            credentials.serverUrl(),
            encryptToken(credentials.serverUrl(), credentials.accessToken()),
            encryptToken(credentials.serverUrl(), credentials.refreshToken()),
            credentials.accessTokenExpiresAt(),
            credentials.keyId()
        );
        byte[] content = mapper.writeValueAsBytes(stored);
        try (VerifiedDirectory base = openBaseDirectory(false);
             VerifiedDirectory server = openServerDirectory(base, credentials.serverUrl(), false)) {
            writeSecureFile(server, entry(CONFIG_FILE), content);
        }
    }

    @Override
    public Optional<DeviceCredentials> loadCredentials(String serverUrl) throws Exception {
        try (VerifiedDirectory base = openBaseDirectory(false);
             VerifiedDirectory server = openServerDirectory(base, serverUrl, false)) {
            byte[] content = readSecureFile(server, entry(CONFIG_FILE));
            StoredCredentials stored = mapper.readValue(content, StoredCredentials.class);
            return Optional.of(new DeviceCredentials(
                stored.serverUrl(),
                decryptToken(serverUrl, stored.accessToken()),
                decryptToken(serverUrl, stored.refreshToken()),
                stored.accessTokenExpiresAt(),
                stored.keyId()
            ));
        } catch (NoSuchFileException ex) {
            return Optional.empty();
        }
    }

    @Override
    public void saveDpopPrivateKey(String serverUrl, String privateKeyJwk) throws Exception {
        byte[] content = encryption.encrypt(serverUrl, privateKeyJwk).getBytes(StandardCharsets.UTF_8);
        try (VerifiedDirectory base = openBaseDirectory(false);
             VerifiedDirectory server = openServerDirectory(base, serverUrl, false)) {
            writeSecureFile(server, entry(DPOP_KEY_FILE), content);
        }
    }

    @Override
    public String loadDpopPrivateKey(String serverUrl) throws Exception {
        try (VerifiedDirectory base = openBaseDirectory(false);
             VerifiedDirectory server = openServerDirectory(base, serverUrl, false)) {
            String encrypted = new String(
                readSecureFile(server, entry(DPOP_KEY_FILE)), StandardCharsets.UTF_8);
            return encryption.decrypt(serverUrl, encrypted);
        } catch (NoSuchFileException ex) {
            throw new IllegalStateException(
                "DPoP key not found for " + serverUrl +
                " — initialize and authorize this server first");
        }
    }

    @Override
    public void setDefaultServer(String serverUrl) throws IOException {
        byte[] content = mapper.writeValueAsBytes(new DefaultsRecord(serverUrl));
        try (VerifiedDirectory base = openBaseDirectory(true)) {
            writeSecureFile(base, entry(DEFAULTS_FILE), content);
        }
    }

    @Override
    public Optional<String> getDefaultServer() throws IOException {
        try (VerifiedDirectory base = openBaseDirectory(false)) {
            DefaultsRecord rec = mapper.readValue(
                readSecureFile(base, entry(DEFAULTS_FILE)), DefaultsRecord.class);
            return Optional.ofNullable(rec.defaultServer())
                .filter(s -> !s.isBlank());
        } catch (NoSuchFileException ex) {
            return Optional.empty();
        }
    }

    @Override
    public List<String> listServers() throws IOException {
        try (VerifiedDirectory base = openBaseDirectory(false)) {
            List<String> servers = new ArrayList<>();
            for (Path candidate : base.stream()) {
                Path name = candidate.getFileName();
                if (name == null) {
                    continue;
                }
                try (VerifiedDirectory server = openChildDirectory(base, name, false, null)) {
                    StoredCredentials stored = mapper.readValue(
                        readSecureFile(server, entry(CONFIG_FILE)), StoredCredentials.class);
                    if (stored.serverUrl() != null && !stored.serverUrl().isBlank()) {
                        servers.add(stored.serverUrl());
                    }
                } catch (Exception ignored) {
                    // Skip links, insecure directories, missing files, and malformed entries.
                }
            }
            return List.copyOf(servers);
        } catch (NoSuchFileException ex) {
            return List.of();
        }
    }

    protected Path serverDir(String serverUrl) {
        return baseDir.resolve(serverEntry(serverUrl));
    }

    public static String toServerKey(String serverUrl) {
        if (serverUrl == null || serverUrl.isBlank()) {
            throw new IllegalArgumentException("Server URL cannot be blank");
        }
        String s = serverUrl;
        if (s.startsWith("https://")) s = s.substring(8);
        else if (s.startsWith("http://")) s = s.substring(7);
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s.replace(':', '_').replace('/', '_');
    }

    protected void ensureBaseDirExists() throws IOException {
        try (VerifiedDirectory ignored = openBaseDirectory(true)) {
            // Opening verifies creation and security properties.
        }
    }

    protected String encryptToken(String serverUrl, String token) throws Exception {
        if (token == null || token.isBlank()) {
            return token;
        }
        return ENC_PREFIX + encryption.encrypt(serverUrl, token);
    }

    protected String decryptToken(String serverUrl, String token) throws Exception {
        if (token == null || token.isBlank()) {
            return token;
        }
        if (!token.startsWith(ENC_PREFIX)) {
            return token;
        }
        return encryption.decrypt(serverUrl, token.substring(ENC_PREFIX.length()));
    }

    /**
     * Retained for subclasses that use this helper for non-store files. Permission
     * failures are surfaced instead of silently accepting a potentially public file.
     */
    protected static void restrictPermissions(Path file) {
        try {
            Files.setAttribute(file, "posix:permissions", FILE_PERMISSIONS,
                LinkOption.NOFOLLOW_LINKS);
        } catch (IOException ex) {
            throw new UncheckedIOException("Could not restrict file permissions for " + file, ex);
        } catch (UnsupportedOperationException ex) {
            throw new IllegalStateException("POSIX file permissions are required", ex);
        }
    }

    private VerifiedDirectory openBaseDirectory(boolean create) throws IOException {
        SecureDirectoryStream<Path> stream = openSecureDirectory(secureBaseDir, create);
        try {
            UserPrincipal owner = verifyBaseDirectory(stream);
            return new VerifiedDirectory(stream, owner);
        } catch (IOException | RuntimeException ex) {
            closeAfterFailure(stream, ex);
            throw ex;
        }
    }

    private VerifiedDirectory openServerDirectory(
        VerifiedDirectory base, String serverUrl, boolean create
    ) throws IOException {
        Path name = serverEntry(serverUrl);
        return openChildDirectory(base, name, create, secureBaseDir.resolve(name));
    }

    private VerifiedDirectory openChildDirectory(
        VerifiedDirectory parent, Path name, boolean create, Path pathForCreate
    ) throws IOException {
        SecureDirectoryStream<Path> stream;
        try {
            stream = parent.stream().newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException ex) {
            if (!create) {
                throw ex;
            }
            createPrivateDirectory(pathForCreate);
            stream = parent.stream().newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS);
        }

        try {
            verifyPrivateDirectory(stream, parent.owner(), pathForCreate == null ? name : pathForCreate);
            return new VerifiedDirectory(stream, parent.owner());
        } catch (IOException | RuntimeException ex) {
            closeAfterFailure(stream, ex);
            throw ex;
        }
    }

    private SecureDirectoryStream<Path> openSecureDirectory(Path directory, boolean create)
        throws IOException {
        Path root = directory.getRoot();
        if (root == null) {
            throw new IOException("Credential-store path has no filesystem root: " + directory);
        }

        DirectoryStream<Path> rootStream = Files.newDirectoryStream(root);
        if (!(rootStream instanceof SecureDirectoryStream<?> secureRoot)) {
            rootStream.close();
            throw new IOException("Filesystem does not support secure directory operations: " + root);
        }

        @SuppressWarnings("unchecked")
        SecureDirectoryStream<Path> current = (SecureDirectoryStream<Path>) secureRoot;
        Path currentPath = root;
        try {
            for (Path component : root.relativize(directory)) {
                SecureDirectoryStream<Path> next;
                try {
                    next = current.newDirectoryStream(component, LinkOption.NOFOLLOW_LINKS);
                } catch (NoSuchFileException ex) {
                    if (!create) {
                        throw ex;
                    }
                    Path child = currentPath.resolve(component);
                    createPrivateDirectory(child);
                    next = current.newDirectoryStream(component, LinkOption.NOFOLLOW_LINKS);
                }
                SecureDirectoryStream<Path> previous = current;
                current = next;
                currentPath = currentPath.resolve(component);
                previous.close();
            }
            return current;
        } catch (IOException | RuntimeException ex) {
            closeAfterFailure(current, ex);
            throw ex;
        }
    }

    private static void createPrivateDirectory(Path directory) throws IOException {
        try {
            Files.createDirectory(directory, DIRECTORY_ATTRIBUTE);
        } catch (FileAlreadyExistsException ex) {
            // A racing entry is accepted only if the descriptor-relative open validates it.
        } catch (UnsupportedOperationException ex) {
            throw new IOException("POSIX directory permissions are required for " + directory, ex);
        }
    }

    private UserPrincipal verifyBaseDirectory(SecureDirectoryStream<Path> directory)
        throws IOException {
        PosixFileAttributes attributes = readDirectoryAttributes(directory);
        verifyDirectoryTypeAndPermissions(attributes, secureBaseDir);

        Path probe = entry(".sshteam-owner-" + UUID.randomUUID());
        boolean created = false;
        try {
            Set<OpenOption> options = Set.of(
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS
            );
            try (SeekableByteChannel ignored = directory.newByteChannel(
                    probe, options, FILE_ATTRIBUTE)) {
                created = true;
            }
            PosixFileAttributes probeAttributes = readFileAttributes(directory, probe);
            if (!probeAttributes.isRegularFile()
                    || !probeAttributes.permissions().equals(FILE_PERMISSIONS)) {
                throw new IOException("Filesystem did not create a private owner probe in "
                    + secureBaseDir);
            }
            if (!attributes.owner().equals(probeAttributes.owner())) {
                throw new IOException("Credential-store directory is not owned by the current process: "
                    + secureBaseDir);
            }
            return attributes.owner();
        } finally {
            if (created) {
                directory.deleteFile(probe);
            }
        }
    }

    private static void verifyPrivateDirectory(
        SecureDirectoryStream<Path> directory, UserPrincipal expectedOwner, Path displayPath
    ) throws IOException {
        PosixFileAttributes attributes = readDirectoryAttributes(directory);
        verifyDirectoryTypeAndPermissions(attributes, displayPath);
        if (!expectedOwner.equals(attributes.owner())) {
            throw new IOException("Credential-store directory has an unexpected owner: " + displayPath);
        }
    }

    private static void verifyDirectoryTypeAndPermissions(
        PosixFileAttributes attributes, Path displayPath
    ) throws IOException {
        if (!attributes.isDirectory()) {
            throw new IOException("Credential-store path is not a directory: " + displayPath);
        }
        if (!attributes.permissions().equals(DIRECTORY_PERMISSIONS)) {
            throw new IOException("Credential-store directory must have permissions rwx------: "
                + displayPath);
        }
    }

    private static PosixFileAttributes readDirectoryAttributes(
        SecureDirectoryStream<Path> directory
    ) throws IOException {
        PosixFileAttributeView view = directory.getFileAttributeView(PosixFileAttributeView.class);
        if (view == null) {
            throw new IOException("Filesystem does not expose POSIX directory attributes");
        }
        return view.readAttributes();
    }

    private static PosixFileAttributes readFileAttributes(
        SecureDirectoryStream<Path> directory, Path file
    ) throws IOException {
        PosixFileAttributeView view = directory.getFileAttributeView(
            file, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("Filesystem does not expose POSIX file attributes for " + file);
        }
        return view.readAttributes();
    }

    private static void verifyPrivateFile(
        VerifiedDirectory directory, Path file
    ) throws IOException {
        PosixFileAttributes attributes = readFileAttributes(directory.stream(), file);
        if (!attributes.isRegularFile()) {
            throw new IOException("Refusing non-regular credential-store file: " + file);
        }
        if (!directory.owner().equals(attributes.owner())) {
            throw new IOException("Credential-store file has an unexpected owner: " + file);
        }
        if (!attributes.permissions().equals(FILE_PERMISSIONS)) {
            throw new IOException("Credential-store file must have permissions rw-------: " + file);
        }
    }

    private static byte[] readSecureFile(VerifiedDirectory directory, Path file)
        throws IOException {
        verifyPrivateFile(directory, file);
        Set<OpenOption> options = Set.of(
            StandardOpenOption.READ,
            LinkOption.NOFOLLOW_LINKS
        );
        try (SeekableByteChannel channel = directory.stream().newByteChannel(file, options)) {
            return java.nio.channels.Channels.newInputStream(channel).readAllBytes();
        }
    }

    private static void writeSecureFile(
        VerifiedDirectory directory, Path file, byte[] content
    ) throws IOException {
        boolean existed = true;
        try {
            verifyPrivateFile(directory, file);
        } catch (NoSuchFileException ex) {
            existed = false;
        }

        Path temporary = privateSibling(file, "tmp");
        Path backup = privateSibling(file, "old");
        Set<OpenOption> options = Set.of(
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS
        );
        boolean temporaryPresent = false;
        try {
            try (SeekableByteChannel channel = directory.stream().newByteChannel(
                    temporary, options, FILE_ATTRIBUTE)) {
                temporaryPresent = true;
                if (!(channel instanceof FileChannel fileChannel)) {
                    throw new IOException("Filesystem does not support durable credential-store writes");
                }
                ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    fileChannel.write(buffer);
                }
                fileChannel.force(true);
            }
        } catch (IOException | RuntimeException failure) {
            try {
                directory.stream().deleteFile(temporary);
            } catch (NoSuchFileException ignored) {
                // The failed creation left no entry to clean up.
            } catch (IOException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }

        if (!temporaryPresent) {
            // Defensive: a successful channel open always marks the temporary entry present.
            try {
                directory.stream().deleteFile(temporary);
            } catch (NoSuchFileException ignored) {
                // Nothing was created.
            }
            throw new IOException("Credential-store temporary file was not created");
        }

        boolean backupPresent = false;
        try {
            verifyPrivateFile(directory, temporary);
            if (existed) {
                // Recheck immediately before replacing an existing entry.
                verifyPrivateFile(directory, file);
                directory.stream().move(file, directory.stream(), backup);
                backupPresent = true;
            }

            try {
                directory.stream().move(temporary, directory.stream(), file);
                temporaryPresent = false;
            } catch (IOException moveFailure) {
                if (backupPresent) {
                    try {
                        directory.stream().move(backup, directory.stream(), file);
                        backupPresent = false;
                    } catch (IOException rollbackFailure) {
                        moveFailure.addSuppressed(rollbackFailure);
                    }
                }
                throw moveFailure;
            }

            try {
                verifyPrivateFile(directory, file);
            } catch (IOException verificationFailure) {
                try {
                    directory.stream().deleteFile(file);
                    if (backupPresent) {
                        directory.stream().move(backup, directory.stream(), file);
                        backupPresent = false;
                    }
                } catch (IOException rollbackFailure) {
                    verificationFailure.addSuppressed(rollbackFailure);
                }
                throw verificationFailure;
            }

            if (backupPresent) {
                directory.stream().deleteFile(backup);
            }
        } finally {
            if (temporaryPresent) {
                try {
                    directory.stream().deleteFile(temporary);
                } catch (NoSuchFileException ignored) {
                    // A successful move already removed the temporary entry.
                }
            }
        }
    }

    private static Path privateSibling(Path file, String purpose) {
        return file.getFileSystem().getPath(
            "." + file + "." + purpose + "-" + UUID.randomUUID());
    }

    private Path serverEntry(String serverUrl) {
        String key = toServerKey(serverUrl);
        Path entry = baseDir.getFileSystem().getPath(key);
        if (entry.isAbsolute()
                || entry.getNameCount() != 1
                || entry.toString().isBlank()
                || ".".equals(entry.toString())
                || "..".equals(entry.toString())) {
            throw new IllegalArgumentException("Server URL does not map to a safe store entry");
        }
        return entry;
    }

    private Path entry(String name) {
        return baseDir.getFileSystem().getPath(name);
    }

    private static void closeAfterFailure(
        SecureDirectoryStream<Path> directory, Exception failure
    ) {
        try {
            directory.close();
        } catch (IOException closeFailure) {
            failure.addSuppressed(closeFailure);
        }
    }

    private record VerifiedDirectory(
        SecureDirectoryStream<Path> stream,
        UserPrincipal owner
    ) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            stream.close();
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static final class StoredCredentials {
        @JsonProperty String serverUrl;
        @JsonProperty String accessToken;
        @JsonProperty String refreshToken;
        @JsonProperty long accessTokenExpiresAt;
        @JsonProperty String keyId;

        StoredCredentials() {}

        StoredCredentials(String serverUrl, String accessToken, String refreshToken,
                          long accessTokenExpiresAt, String keyId) {
            this.serverUrl = serverUrl;
            this.accessToken = accessToken;
            this.refreshToken = refreshToken;
            this.accessTokenExpiresAt = accessTokenExpiresAt;
            this.keyId = keyId;
        }

        String serverUrl() { return serverUrl; }
        String accessToken() { return accessToken; }
        String refreshToken() { return refreshToken; }
        long accessTokenExpiresAt() { return accessTokenExpiresAt; }
        String keyId() { return keyId; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static final class DefaultsRecord {
        @JsonProperty String defaultServer;

        DefaultsRecord() {}

        DefaultsRecord(String defaultServer) {
            this.defaultServer = defaultServer;
        }

        String defaultServer() { return defaultServer; }
    }
}
