package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ApiKeyHash;
import io.github.pedromalex.vault.domain.AssociatedData;
import io.github.pedromalex.vault.domain.AuditChainHead;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditEntry;
import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditFilter;
import io.github.pedromalex.vault.domain.AuditMac;
import io.github.pedromalex.vault.domain.AuditMacs;
import io.github.pedromalex.vault.domain.Client;
import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientName;
import io.github.pedromalex.vault.domain.ClientScope;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.DataKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyIncident;
import io.github.pedromalex.vault.domain.MasterKeyIncidentRepository;
import io.github.pedromalex.vault.domain.MasterKeyRotation;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.RetiredMasterKey;
import io.github.pedromalex.vault.domain.RetiredMasterKeyRepository;
import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretSummary;
import io.github.pedromalex.vault.domain.SecretVersion;
import io.github.pedromalex.vault.domain.SecretVersionRef;
import io.github.pedromalex.vault.domain.SensitiveValue;
import io.github.pedromalex.vault.domain.UnreadableAuditEntryException;
import io.github.pedromalex.vault.domain.ValueCipher;
import io.github.pedromalex.vault.domain.VersionConflictException;
import io.github.pedromalex.vault.domain.WrappedDataKey;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * In-memory stand-ins for the domain ports. The crypto fakes keep the one property the use cases
 * rely on: decrypting with another key or another associated data fails, like AEAD does.
 */
final class Fakes {

    private Fakes() {
    }

    /** A client with the given path policies, such as {@code "payments/*"}; with none, it reaches nothing. */
    static AuthenticatedClient policies(String... policies) {
        Client client = new Client(ClientId.newId(), ClientName.of("fake-client"), ClientScope.CLIENT,
                new ApiKeyHash(new byte[32]));
        return new AuthenticatedClient(client,
                new ClientPolicies(Arrays.stream(policies).map(PathPolicy::parse).collect(Collectors.toSet())));
    }

    /** An admin client with no policies: admins manage clients and never reach secrets. */
    static AuthenticatedClient admin() {
        Client client = new Client(ClientId.newId(), ClientName.of("fake-admin"), ClientScope.ADMIN,
                new ApiKeyHash(new byte[32]));
        return new AuthenticatedClient(client, ClientPolicies.none());
    }

    /**
     * The audit chain in memory, checking the same rule as the database: the head must be locked before an
     * entry is appended, and the entry must link to it.
     */
    static final class AuditChain implements AuditChainRepository {

        final List<AuditEntry> entries = new ArrayList<>();
        private AuditChainHead head = AuditChainHead.empty();
        private boolean locked;
        /** When set, the next append fails as a broken database would. */
        boolean failNextAppend;
        /** Sequences whose rows were edited into something that no longer forms an entry. */
        final Set<Long> unreadable = new HashSet<>();

        @Override
        public AuditChainHead lockHead() {
            locked = true;
            return head;
        }

        @Override
        public void append(AuditEntry entry) {
            if (!locked) {
                throw new IllegalStateException("append without lockHead");
            }
            locked = false;
            if (failNextAppend) {
                failNextAppend = false;
                throw new IllegalStateException("simulated audit failure");
            }
            if (entry.sequence() != head.sequence() + 1 || !entry.previousMac().equals(head.mac())) {
                throw new IllegalStateException("the entry does not link to the head");
            }
            entries.add(entry);
            head = new AuditChainHead(entry.sequence(), entry.mac());
        }

        @Override
        public AuditChainHead currentHead() {
            return head;
        }

        @Override
        public List<AuditEntry> findOldestFirst(long after, int limit) {
            return entries.stream()
                    .sorted(Comparator.comparingLong(AuditEntry::sequence))
                    .filter(entry -> entry.sequence() > after)
                    .limit(limit)
                    .peek(entry -> {
                        if (unreadable.contains(entry.sequence())) {
                            throw new UnreadableAuditEntryException("unreadable entry", null);
                        }
                    })
                    .toList();
        }

        @Override
        public List<AuditEntry> findNewestFirst(AuditFilter filter, Optional<Long> before, int limit) {
            return entries.reversed().stream()
                    .filter(entry -> before.map(sequence -> entry.sequence() < sequence).orElse(true))
                    .filter(filter::matches)
                    .limit(limit)
                    .toList();
        }

        List<AuditEvent> events() {
            return entries.stream().map(AuditEntry::event).toList();
        }
    }

    /**
     * A stand-in MAC: SHA-256 of a key followed by the input, deterministic and good enough to link entries. Another
     * key stands for an attacker who rebuilds the chain without the audit key.
     */
    static final class Macs implements AuditMacs {

        private final String key;

        Macs() {
            this("fake-audit-key");
        }

        Macs(String key) {
            this.key = key;
        }

        @Override
        public AuditMac compute(byte[] input) {
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                digest.update(key.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                return new AuditMac(digest.digest(input));
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public boolean verify(byte[] input, AuditMac mac) {
            return compute(input).equals(mac);
        }
    }

    /** A trail on a chain of its own, for tests that do not look at the entries. */
    static AuditTrail auditTrail() {
        return auditTrail(new AuditChain());
    }

    static AuditTrail auditTrail(AuditChain chain) {
        return new AuditTrail(chain, new Macs(), fixedClock());
    }

    /** The fixed time of the fake audit trail. */
    static Clock fixedClock() {
        return Clock.fixed(Instant.parse("2027-01-11T10:00:00Z"), ZoneOffset.UTC);
    }

    static final class Repository implements SecretRepository {

        final Map<SecretPath, TreeMap<Integer, SecretVersion>> versions = new HashMap<>();
        /** How many of the next addVersion calls fail as if another writer took the version first. */
        int conflictsToSimulate;
        /** Every call through the port, so a test can prove a denied request never reached storage. */
        int calls;

        @Override
        public void createFirstVersion(SecretVersion version) {
            calls++;
            if (versions.containsKey(version.path())) {
                throw new SecretAlreadyExistsException();
            }
            versions.put(version.path(), new TreeMap<>(Map.of(version.version(), version)));
        }

        @Override
        public void addVersion(SecretVersion version, int retained) {
            calls++;
            if (conflictsToSimulate > 0) {
                conflictsToSimulate--;
                throw new VersionConflictException();
            }
            TreeMap<Integer, SecretVersion> all = versions.get(version.path());
            if (all.containsKey(version.version())) {
                throw new VersionConflictException();
            }
            all.put(version.version(), version);
            all.headMap(version.version() - retained + 1).clear();
        }

        @Override
        public Optional<SecretVersion> findLatest(SecretPath path) {
            calls++;
            return Optional.ofNullable(versions.get(path)).map(all -> all.lastEntry().getValue());
        }

        @Override
        public Optional<SecretVersion> findVersion(SecretPath path, int version) {
            calls++;
            return Optional.ofNullable(versions.get(path)).map(all -> all.get(version));
        }

        @Override
        public List<SecretSummary> list(Optional<SecretPath> prefix) {
            calls++;
            return versions.entrySet().stream()
                    .filter(entry -> prefix.map(entry.getKey()::isWithin).orElse(true))
                    .sorted(Map.Entry.comparingByKey(Comparator.comparing(SecretPath::value)))
                    .map(entry -> new SecretSummary(entry.getKey(), List.copyOf(entry.getValue().keySet())))
                    .toList();
        }

        @Override
        public boolean delete(SecretPath path) {
            calls++;
            return versions.remove(path) != null;
        }

        @Override
        public List<SecretVersion> findWrappedByOtherKeys(int keyId, Optional<SecretVersionRef> after, int limit) {
            calls++;
            return versions.values().stream()
                    .flatMap(all -> all.values().stream())
                    .filter(version -> version.wrappedKey().kekKeyId() != keyId)
                    .filter(version -> after.map(cursor -> BATCH_ORDER.compare(version.ref(), cursor) > 0).orElse(true))
                    .sorted(Comparator.comparing(SecretVersion::ref, BATCH_ORDER))
                    .limit(limit)
                    .toList();
        }

        @Override
        public List<SecretVersion> findAfter(Optional<SecretVersionRef> after, int limit) {
            calls++;
            return versions.values().stream()
                    .flatMap(all -> all.values().stream())
                    .filter(version -> after.map(cursor -> BATCH_ORDER.compare(version.ref(), cursor) > 0).orElse(true))
                    .sorted(Comparator.comparing(SecretVersion::ref, BATCH_ORDER))
                    .limit(limit)
                    .toList();
        }

        @Override
        public boolean replaceSealed(SecretVersion version, byte[] ciphertext, WrappedDataKey wrapped) {
            calls++;
            TreeMap<Integer, SecretVersion> all = versions.get(version.path());
            SecretVersion stored = all == null ? null : all.get(version.version());
            if (stored == null || !Arrays.equals(stored.wrappedKey().bytes(), version.wrappedKey().bytes())) {
                return false;
            }
            all.put(version.version(), new SecretVersion(stored.id(), stored.path(), stored.version(), ciphertext,
                    wrapped));
            return true;
        }

        @Override
        public boolean replaceWrappedKey(SecretVersion version, WrappedDataKey rewrapped) {
            calls++;
            TreeMap<Integer, SecretVersion> all = versions.get(version.path());
            SecretVersion stored = all == null ? null : all.get(version.version());
            if (stored == null || !Arrays.equals(stored.wrappedKey().bytes(), version.wrappedKey().bytes())) {
                return false;
            }
            all.put(version.version(), new SecretVersion(stored.id(), stored.path(), stored.version(),
                    stored.ciphertext(), rewrapped));
            return true;
        }

        @Override
        public Map<Integer, Long> countVersionsByKekKeyId() {
            calls++;
            return versions.values().stream()
                    .flatMap(all -> all.values().stream())
                    .collect(Collectors.groupingBy(version -> version.wrappedKey().kekKeyId(), Collectors.counting()));
        }

        /** The order PostgreSQL gives (secret_id, version): a UUID compares as unsigned bytes, as its text does. */
        private static final Comparator<SecretVersionRef> BATCH_ORDER = Comparator
                .comparing((SecretVersionRef ref) -> ref.secretId().value().toString())
                .thenComparingInt(SecretVersionRef::version);

        SecretVersion latest(SecretPath path) {
            return findLatest(path).orElseThrow();
        }

        void replace(SecretVersion version) {
            versions.get(version.path()).put(version.version(), version);
        }
    }

    /** Ciphertexts are opaque handles; the real data stays here, keyed by handle. */
    static final class Cipher implements ValueCipher {

        private record Sealed(byte[] key, byte[] aad, byte[] plaintext) {
        }

        private final Map<String, Sealed> sealed = new HashMap<>();
        final List<DataKey> issuedKeys = new ArrayList<>();

        @Override
        public DataKey newDataKey() {
            DataKey key = new DataKey(SensitiveValue.of(uuidBytes()));
            issuedKeys.add(key);
            return key;
        }

        @Override
        public byte[] encrypt(DataKey key, SensitiveValue plaintext, AssociatedData aad) {
            byte[] handle = uuidBytes();
            sealed.put(Arrays.toString(handle), new Sealed(key.material().reveal(), aad.bytes(), plaintext.reveal()));
            return handle;
        }

        @Override
        public SensitiveValue decrypt(DataKey key, byte[] ciphertext, AssociatedData aad) {
            Sealed entry = sealed.get(Arrays.toString(ciphertext));
            if (entry == null || !Arrays.equals(entry.key(), key.material().reveal())
                    || !Arrays.equals(entry.aad(), aad.bytes())) {
                throw new SecretIntegrityException("fake decryption failed", null);
            }
            return SensitiveValue.of(entry.plaintext());
        }
    }

    static final class Wrapper implements DataKeyWrapper {

        static final int KEK_KEY_ID = 42;

        /** The key new data keys are wrapped by; a test changes it as an operator promotes a new KEK key. */
        int primaryKeyId = KEK_KEY_ID;

        /** The keys the keyset holds besides the primary; a test removes one as the operator destroys it. */
        final Set<Integer> keyIds = new HashSet<>(Set.of(KEK_KEY_ID));
        final Set<Integer> disabledKeyIds = new HashSet<>();

        private record Wrapped(byte[] key, byte[] aad) {
        }

        private final Map<String, Wrapped> wrapped = new HashMap<>();
        final List<DataKey> unwrappedKeys = new ArrayList<>();

        @Override
        public WrappedDataKey wrap(DataKey key, AssociatedData aad) {
            byte[] handle = uuidBytes();
            wrapped.put(Arrays.toString(handle), new Wrapped(key.material().reveal(), aad.bytes()));
            return new WrappedDataKey(handle, primaryKeyId);
        }

        @Override
        public int primaryKeyId() {
            return primaryKeyId;
        }

        @Override
        public Set<Integer> keyIds() {
            Set<Integer> all = new HashSet<>(keyIds);
            all.add(primaryKeyId);
            return all;
        }

        @Override
        public void disable(int keyId) {
            if (keyId == primaryKeyId) {
                throw new IllegalArgumentException("the primary key cannot be disabled");
            }
            disabledKeyIds.add(keyId);
        }

        @Override
        public DataKey unwrap(WrappedDataKey key, AssociatedData aad) {
            if (disabledKeyIds.contains(key.kekKeyId())) {
                throw new SecretIntegrityException("fake unwrap with a disabled key", null);
            }
            Wrapped entry = wrapped.get(Arrays.toString(key.bytes()));
            if (entry == null || !Arrays.equals(entry.aad(), aad.bytes())) {
                throw new SecretIntegrityException("fake unwrap failed", null);
            }
            DataKey dataKey = new DataKey(SensitiveValue.of(entry.key()));
            unwrappedKeys.add(dataKey);
            return dataKey;
        }
    }

    /** The latest master key rotation in memory; the lock is a no-op, as there is a single thread. */
    static final class MasterKeyRotations implements MasterKeyRotationRepository {

        MasterKeyRotation latest;

        @Override
        public Optional<MasterKeyRotation> lock() {
            return find();
        }

        @Override
        public Optional<MasterKeyRotation> find() {
            return Optional.ofNullable(latest);
        }

        @Override
        public void save(MasterKeyRotation rotation) {
            latest = rotation;
        }
    }

    /** The latest master key incident and its affected paths in memory; the lock is a no-op. */
    static final class MasterKeyIncidents implements MasterKeyIncidentRepository {

        MasterKeyIncident latest;
        final Set<SecretPath> affected = new HashSet<>();

        @Override
        public Optional<MasterKeyIncident> lock() {
            return find();
        }

        @Override
        public Optional<MasterKeyIncident> find() {
            return Optional.ofNullable(latest);
        }

        @Override
        public void save(MasterKeyIncident incident) {
            latest = incident;
        }

        @Override
        public void addAffectedPath(SecretPath path) {
            affected.add(path);
        }

        @Override
        public List<SecretPath> affectedPaths() {
            return affected.stream().sorted(Comparator.comparing(SecretPath::value)).toList();
        }

        @Override
        public void clearAffectedPaths() {
            affected.clear();
        }
    }

    /** The retired KEK keys in memory, by key id. */
    static final class RetiredMasterKeys implements RetiredMasterKeyRepository {

        final Map<Integer, RetiredMasterKey> keys = new TreeMap<>();

        @Override
        public List<RetiredMasterKey> findAll() {
            return List.copyOf(keys.values());
        }

        @Override
        public void save(RetiredMasterKey key) {
            keys.put(key.keyId(), key);
        }

        @Override
        public void delete(int keyId) {
            keys.remove(keyId);
        }
    }

    /** A clock a test moves forward by hand, starting at the fixed time of the fake audit trail. */
    static final class MutableClock extends Clock {

        private Instant now = fixedClock().instant();

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }

    private static byte[] uuidBytes() {
        UUID uuid = UUID.randomUUID();
        return ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits()).array();
    }
}
