package com.sshteam.lib;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AbstractFileDeviceStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void rejectsTraversalInputsAcrossEveryServerOperation() throws Exception {
        Path baseDir = tempDir.resolve("store");
        Files.createDirectories(baseDir);
        Path outsideConfig = tempDir.resolve("config.json");
        Path outsideDpopKey = tempDir.resolve("dpop-key.enc");
        Files.writeString(outsideConfig, "config sentinel", StandardCharsets.UTF_8);
        Files.writeString(outsideDpopKey, "key sentinel", StandardCharsets.UTF_8);
        TestFileDeviceStore store = new TestFileDeviceStore(baseDir);

        List<String> traversalInputs = List.of(
            "https://..",
            "https://../",
            ".",
            tempDir.resolve("absolute").toString(),
            "..\\..\\escape",
            "https://example.com\\..\\escape",
            "https://%2e%2e",
            "https://example.com/%2e%2e"
        );

        for (String serverUrl : traversalInputs) {
            assertThatThrownBy(() -> store.initServer(serverUrl))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> store.saveCredentials(credentials(serverUrl, "token")))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> store.loadCredentials(serverUrl))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> store.saveDpopPrivateKey(serverUrl, "private key"))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> store.loadDpopPrivateKey(serverUrl))
                .isInstanceOf(IllegalArgumentException.class);
        }

        assertThat(outsideConfig).hasContent("config sentinel");
        assertThat(outsideDpopKey).hasContent("key sentinel");
    }

    @Test
    void derivesSafeDistinctKeysFromCanonicalOrigins() {
        String httpsKey = AbstractFileDeviceStore.toServerKey("https://SSHteam.example.com/");
        String httpKey = AbstractFileDeviceStore.toServerKey("http://sshteam.example.com");

        assertThat(httpsKey)
            .isEqualTo(AbstractFileDeviceStore.toServerKey("sshteam.example.com"))
            .matches("server-v1-[A-Za-z0-9_-]{43}")
            .doesNotContain("/", "\\", "..");
        assertThat(httpKey).isNotEqualTo(httpsKey);
        assertThat(Path.of(httpsKey).getNameCount()).isEqualTo(1);
        assertThat(Path.of(httpKey).getNameCount()).isEqualTo(1);
    }

    @Test
    void storesAndLoadsLegitimateServersWithinTheConfiguredRoot() throws Exception {
        Path baseDir = tempDir.resolve("store");
        TestFileDeviceStore store = new TestFileDeviceStore(baseDir);
        String httpsServer = "https://sshteam.example.com";
        String httpServer = "http://sshteam.example.com";

        store.initServer(httpsServer);
        store.initServer(httpServer);
        store.saveCredentials(credentials(httpsServer, "https token"));
        store.saveCredentials(credentials(httpServer, "http token"));
        store.saveDpopPrivateKey(httpsServer, "private JWK");

        assertThat(store.loadCredentials(httpsServer).orElseThrow().accessToken())
            .isEqualTo("https token");
        assertThat(store.loadCredentials(httpServer).orElseThrow().accessToken())
            .isEqualTo("http token");
        assertThat(store.loadDpopPrivateKey(httpsServer)).isEqualTo("private JWK");
        assertThat(store.listServers()).containsExactlyInAnyOrder(httpsServer, httpServer);
        assertThat(store.directoryFor(httpsServer)).startsWith(baseDir.toAbsolutePath().normalize());
        assertThat(store.directoryFor(httpServer)).startsWith(baseDir.toAbsolutePath().normalize());
    }

    private static DeviceCredentials credentials(String serverUrl, String accessToken) {
        return new DeviceCredentials(
            serverUrl,
            accessToken,
            "refresh token",
            Instant.parse("2030-01-01T00:00:00Z").getEpochSecond(),
            "key-id"
        );
    }

    private static final class TestFileDeviceStore extends AbstractFileDeviceStore {

        private TestFileDeviceStore(Path baseDir) {
            super(baseDir, new DeviceStoreEncryption() {
                @Override
                public String encrypt(String serverUrl, String plainText) {
                    return plainText;
                }

                @Override
                public String decrypt(String serverUrl, String cipherText) {
                    return cipherText;
                }
            });
        }

        private Path directoryFor(String serverUrl) {
            return serverDir(serverUrl);
        }
    }
}
