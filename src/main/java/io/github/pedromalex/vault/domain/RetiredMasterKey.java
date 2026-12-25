package io.github.pedromalex.vault.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A KEK key a routine rotation moved away from, on its way out of the keyset (T3, ADR-0002). Once no stored version
 * references it, it is disabled: the vault stops unwrapping with it. A grace period later its destruction is
 * allowed, and the operator removes it from the keyset file, since the vault never writes that file. The grace keeps
 * a recent database backup readable for a while. The vault records the destruction when it starts without the key.
 *
 * @param keyId         the KEK key on its way out
 * @param retiredBy     the admin who started the rotation that retired it; its audit entries are on their behalf
 * @param disabledAt    when the last version referencing it moved to another key; empty until then
 * @param destroyableAt from when the operator may remove it from the keyset; set together with {@code disabledAt}
 * @param destroyedAt   when the vault first started without it in the keyset; empty while the keyset holds it
 */
public record RetiredMasterKey(int keyId, ClientId retiredBy, Optional<Instant> disabledAt,
        Optional<Instant> destroyableAt, Optional<Instant> destroyedAt) {

    /** Where a retired key stands, as an admin and the operator's script read it. */
    public enum Stage {
        RETIRING,
        DISABLED,
        DESTROYABLE,
        DESTROYED
    }

    public RetiredMasterKey {
        Objects.requireNonNull(retiredBy, "retiredBy");
        Objects.requireNonNull(disabledAt, "disabledAt");
        Objects.requireNonNull(destroyableAt, "destroyableAt");
        Objects.requireNonNull(destroyedAt, "destroyedAt");
        if (disabledAt.isPresent() != destroyableAt.isPresent()) {
            throw new IllegalArgumentException("a key is disabled and given its destruction date at once");
        }
    }

    public static RetiredMasterKey retiring(int keyId, ClientId admin) {
        return new RetiredMasterKey(keyId, admin, Optional.empty(), Optional.empty(), Optional.empty());
    }

    /** Disabled now; its destruction is allowed once the grace has passed. */
    public RetiredMasterKey disable(Instant now, Duration grace) {
        return new RetiredMasterKey(keyId, retiredBy, Optional.of(now), Optional.of(now.plus(grace)), destroyedAt);
    }

    public RetiredMasterKey markDestroyed(Instant now) {
        return new RetiredMasterKey(keyId, retiredBy, disabledAt, destroyableAt, Optional.of(now));
    }

    /** Enabled again and waiting, with no destruction date: versions reference it once more. */
    public RetiredMasterKey backToRetiring() {
        return retiring(keyId, retiredBy);
    }

    public boolean disabled() {
        return disabledAt.isPresent();
    }

    public boolean destroyed() {
        return destroyedAt.isPresent();
    }

    /**
     * @param referenced whether any stored version references the key now. A key referenced again, as after a
     *                   backup was restored during the grace, is never destroyable: destroying it would lose those
     *                   versions.
     */
    public Stage stage(Instant now, boolean referenced) {
        if (destroyed()) {
            return Stage.DESTROYED;
        }
        if (destroyableAt.isEmpty()) {
            return Stage.RETIRING;
        }
        if (referenced || now.isBefore(destroyableAt.get())) {
            return Stage.DISABLED;
        }
        return Stage.DESTROYABLE;
    }
}
