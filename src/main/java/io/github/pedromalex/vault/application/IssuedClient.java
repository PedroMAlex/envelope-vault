package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKey;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientScope;

/**
 * A client right after it was created, with its key in clear. This is the only moment the key exists
 * outside its owner's hands: the vault keeps just the hash.
 */
public record IssuedClient(ClientId id, ClientName name, ClientScope scope, ApiKey key) {
}
