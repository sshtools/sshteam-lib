package com.sshteam.lib;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ServerTransportSecurityTest {

    @Test
    void publicClientsRejectPlaintextHttp() {
        InMemoryDeviceStore store = new InMemoryDeviceStore();

        assertThatThrownBy(() -> new SshteamClient(store, "http://example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> new SshteamClient(store, "http://127.0.0.1:8080", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> ServerUrlNormalizer.normalize("http://example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> store.resolveServer("http://example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> new SshteamHttpClient("http://example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> new SshteamHttpClient("http://127.0.0.1:8080"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Server URL scheme must be https");
        assertThatThrownBy(() -> new SshteamHttpClient("http://example.com", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("127.0.0.1");
    }

    @Test
    void loopbackTestPathRejectsAliases() {
        assertThatThrownBy(() -> new SshteamHttpClient("http://localhost:8080", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("127.0.0.1");
        assertThatThrownBy(() -> new SshteamHttpClient("http://127.0.0.2:8080", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("127.0.0.1");
        assertThatThrownBy(() -> new SshteamHttpClient("http://2130706433:8080", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("127.0.0.1");
    }

    @Test
    void loopbackTestPathAllowsExactAddress() {
        assertThatCode(() -> SshteamClient.forTestingWithLoopbackHttp(
                new InMemoryDeviceStore(), "http://127.0.0.1:8080"))
                .doesNotThrowAnyException();
        assertThat(new SshteamHttpClient("http://127.0.0.1:8080/", true).getServerUrl())
                .isEqualTo("http://127.0.0.1:8080");
    }

    @Test
    void httpsNormalizationRemainsSupported() {
        assertThat(ServerUrlNormalizer.normalize("sshteam.example.com"))
                .isEqualTo("https://sshteam.example.com");
        assertThat(new SshteamHttpClient("https://sshteam.example.com/").getServerUrl())
                .isEqualTo("https://sshteam.example.com");
        assertThat(new SshteamHttpClient("https://sshteam.example.com/base/").getServerUrl())
                .isEqualTo("https://sshteam.example.com/base");
    }
}
