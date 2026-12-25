package io.github.pedromalex.vault.domain;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * One link of the audit chain (threat T6, ADR-0004): the event, where it sits in the chain and when it
 * happened, the MAC of the entry before it and its own MAC over all of that.
 */
public record AuditEntry(long sequence, Instant occurredAt, AuditEvent event, AuditMac previousMac, AuditMac mac) {

    private static final byte FORMAT = 1;

    public AuditEntry {
        Objects.requireNonNull(occurredAt, "occurredAt");
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(previousMac, "previousMac");
        Objects.requireNonNull(mac, "mac");
        if (sequence < 1) {
            throw new IllegalArgumentException("the sequence starts at 1");
        }
        // The database keeps microseconds; a finer time would not survive the round trip and the MAC
        // could never be checked again.
        if (!occurredAt.truncatedTo(ChronoUnit.MICROS).equals(occurredAt)) {
            throw new IllegalArgumentException("the time must be in whole microseconds");
        }
    }

    /**
     * The bytes the MAC of an entry is computed over. Every field has a fixed size or a length in front, and
     * every optional field a presence flag, so two different entries can never produce the same bytes:
     *
     * <pre>
     * format (1 byte, = 1) | sequence (8) | microseconds since the epoch (8) | client UUID (16)
     * | operation | path flag (1) [ path ] | version flag (1) [ version (4) ] | outcome | previous MAC
     * </pre>
     *
     * where operation, path, outcome and previous MAC are each a 4-byte length followed by the bytes (text in
     * UTF-8), and every number is big-endian.
     */
    public static byte[] macInput(long sequence, Instant occurredAt, AuditEvent event, AuditMac previousMac) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.writeByte(FORMAT);
            out.writeLong(sequence);
            out.writeLong(ChronoUnit.MICROS.between(Instant.EPOCH, occurredAt));
            writeUuid(out, event.client().value());
            writeText(out, event.operation().name());
            out.writeBoolean(event.path().isPresent());
            if (event.path().isPresent()) {
                writeText(out, event.path().get().value());
            }
            out.writeBoolean(event.version().isPresent());
            if (event.version().isPresent()) {
                out.writeInt(event.version().get());
            }
            out.writeBoolean(event.subject().isPresent());
            if (event.subject().isPresent()) {
                writeUuid(out, event.subject().get().value());
            }
            out.writeBoolean(event.policy().isPresent());
            if (event.policy().isPresent()) {
                writeText(out, event.policy().get().toString());
            }
            writeText(out, event.outcome().name());
            writeBytes(out, previousMac.bytes());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot happen: writing to memory", e);
        }
        return buffer.toByteArray();
    }

    private static void writeUuid(DataOutputStream out, UUID uuid) throws IOException {
        out.writeLong(uuid.getMostSignificantBits());
        out.writeLong(uuid.getLeastSignificantBits());
    }

    private static void writeText(DataOutputStream out, String text) throws IOException {
        writeBytes(out, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeBytes(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }
}
