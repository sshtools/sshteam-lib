package com.sshteam.lib;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AbstractFileDeviceStoreTest {

    private static final String SERVER = "https://team.example";

    @TempDir
    Path tempDir;

    @BeforeEach
    void requireSecurePosixFileSystem() throws IOException {
        assumeTrue(Files.getFileStore(tempDir).supportsFileAttributeView("posix"));
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(tempDir)) {
            assumeTrue(stream instanceof SecureDirectoryStream<?>);
        }
    }

    @Test
    void roundTripsStoreDataWithPrivatePermissions() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        DeviceCredentials credentials = new DeviceCredentials(
            SERVER, "access-token", "refresh-token", 123456789L, "key-id");

        store.initServer(SERVER);
        store.saveCredentials(credentials);
        store.saveDpopPrivateKey(SERVER, "private-jwk");
        store.setDefaultServer(SERVER);

        assertThat(store.loadCredentials(SERVER)).contains(credentials);
        assertThat(store.loadDpopPrivateKey(SERVER)).isEqualTo("private-jwk");
        assertThat(store.getDefaultServer()).contains(SERVER);
        assertThat(store.listServers()).containsExactly(SERVER);
        Path server = root.resolve(AbstractFileDeviceStore.toServerKey(SERVER));
        assertThat(Files.getPosixFilePermissions(root))
            .isEqualTo(PosixFilePermissions.fromString("rwx------"));
        assertThat(Files.getPosixFilePermissions(server))
            .isEqualTo(PosixFilePermissions.fromString("rwx------"));
        assertThat(Files.getPosixFilePermissions(root.resolve(
            AbstractFileDeviceStore.DEFAULTS_FILE)))
            .isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(Files.getPosixFilePermissions(server.resolve(
            AbstractFileDeviceStore.CONFIG_FILE)))
            .isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(Files.getPosixFilePermissions(server.resolve(
            AbstractFileDeviceStore.DPOP_KEY_FILE)))
            .isEqualTo(PosixFilePermissions.fromString("rw-------"));
    }

    @Test
    void rejectsBaseDirectorySymlinkWithoutCreatingOutsideEntries() throws Exception {
        Path outside = Files.createDirectory(tempDir.resolve("outside"));
        Path root = tempDir.resolve("store");
        Files.createSymbolicLink(root, outside);

        TestStore store = new TestStore(root);

        assertThatThrownBy(() -> store.initServer(SERVER))
            .isInstanceOf(IOException.class);
        assertThat(outside.resolve(AbstractFileDeviceStore.toServerKey(SERVER)))
            .doesNotExist();
    }

    @Test
    void rejectsServerDirectorySymlinkWithoutCreatingOutsideEntries() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        store.initServer("https://existing.example");
        Path outside = Files.createDirectory(tempDir.resolve("outside"));
        Files.createSymbolicLink(
            root.resolve(AbstractFileDeviceStore.toServerKey(SERVER)), outside);

        assertThatThrownBy(() -> store.initServer(SERVER))
            .isInstanceOf(IOException.class);
        assertThat(outside).isEmptyDirectory();
    }

    @Test
    void rejectsFinalFileSymlinksWithoutChangingTargets() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        store.initServer(SERVER);
        Path server = root.resolve(AbstractFileDeviceStore.toServerKey(SERVER));
        Path configTarget = writeSentinel("config-target");
        Path keyTarget = writeSentinel("key-target");
        Path defaultsTarget = writeSentinel("defaults-target");
        Files.createSymbolicLink(server.resolve(AbstractFileDeviceStore.CONFIG_FILE), configTarget);
        Files.createSymbolicLink(server.resolve(AbstractFileDeviceStore.DPOP_KEY_FILE), keyTarget);
        Files.createSymbolicLink(root.resolve(AbstractFileDeviceStore.DEFAULTS_FILE), defaultsTarget);
        DeviceCredentials credentials = new DeviceCredentials(
            SERVER, "access-token", "refresh-token", 123456789L, "key-id");

        assertThatThrownBy(() -> store.saveCredentials(credentials))
            .isInstanceOf(IOException.class);
        assertThatThrownBy(() -> store.saveDpopPrivateKey(SERVER, "private-jwk"))
            .isInstanceOf(IOException.class);
        assertThatThrownBy(() -> store.setDefaultServer(SERVER))
            .isInstanceOf(IOException.class);

        assertThat(Files.readString(configTarget)).isEqualTo("sentinel");
        assertThat(Files.readString(keyTarget)).isEqualTo("sentinel");
        assertThat(Files.readString(defaultsTarget)).isEqualTo("sentinel");
    }

    @Test
    void rejectsSymlinkReadsAndEnumeration() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        store.initServer(SERVER);
        Path server = root.resolve(AbstractFileDeviceStore.toServerKey(SERVER));
        Path target = writeSentinel("target");
        Files.createSymbolicLink(server.resolve(AbstractFileDeviceStore.CONFIG_FILE), target);
        Files.createSymbolicLink(server.resolve(AbstractFileDeviceStore.DPOP_KEY_FILE), target);
        Files.createSymbolicLink(root.resolve(AbstractFileDeviceStore.DEFAULTS_FILE), target);

        assertThatThrownBy(() -> store.loadCredentials(SERVER))
            .isInstanceOf(IOException.class);
        assertThatThrownBy(() -> store.loadDpopPrivateKey(SERVER))
            .isInstanceOf(IOException.class);
        assertThatThrownBy(store::getDefaultServer)
            .isInstanceOf(IOException.class);
        assertThat(store.listServers()).isEmpty();
    }

    @Test
    void rejectsOverlyPermissiveExistingStore() throws Exception {
        Path root = Files.createDirectory(tempDir.resolve("store"));
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxr-xr-x"));
        TestStore store = new TestStore(root);

        assertThatThrownBy(() -> store.initServer(SERVER))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("rwx------");
        assertThat(root).isEmptyDirectory();
    }

    @Test
    void rejectsOverlyPermissiveExistingCredentialFile() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        store.initServer(SERVER);
        Path config = root.resolve(AbstractFileDeviceStore.toServerKey(SERVER))
            .resolve(AbstractFileDeviceStore.CONFIG_FILE);
        Files.writeString(config, "sentinel", StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(config, PosixFilePermissions.fromString("rw-r--r--"));
        DeviceCredentials credentials = new DeviceCredentials(
            SERVER, "access-token", "refresh-token", 123456789L, "key-id");

        assertThatThrownBy(() -> store.saveCredentials(credentials))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("rw-------");
        assertThat(Files.readString(config)).isEqualTo("sentinel");
    }

    @Test
    void replacesHardLinkEntryWithoutChangingOutsideInode() throws Exception {
        Path root = tempDir.resolve("store");
        TestStore store = new TestStore(root);
        store.initServer(SERVER);
        Path target = writeSentinel("hard-link-target");
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        Path config = root.resolve(AbstractFileDeviceStore.toServerKey(SERVER))
            .resolve(AbstractFileDeviceStore.CONFIG_FILE);
        Files.createLink(config, target);
        DeviceCredentials credentials = new DeviceCredentials(
            SERVER, "access-token", "refresh-token", 123456789L, "key-id");

        store.saveCredentials(credentials);

        assertThat(Files.readString(target)).isEqualTo("sentinel");
        assertThat(store.loadCredentials(SERVER)).contains(credentials);
    }

    private Path writeSentinel(String name) throws IOException {
        return Files.writeString(tempDir.resolve(name), "sentinel", StandardCharsets.UTF_8);
    }

    private static final class TestStore extends AbstractFileDeviceStore {
        TestStore(Path baseDir) {
            super(baseDir, new PrefixEncryption());
        }
    }

    private static final class PrefixEncryption implements DeviceStoreEncryption {
        private static final String PREFIX = "encrypted:";

        @Override
        public String encrypt(String serverUrl, String plainText) {
            return PREFIX + plainText;
        }

        @Override
        public String decrypt(String serverUrl, String cipherText) {
            if (!cipherText.startsWith(PREFIX)) {
                throw new IllegalArgumentException("Missing encrypted prefix");
            }
            return cipherText.substring(PREFIX.length());
        }
    }
}
