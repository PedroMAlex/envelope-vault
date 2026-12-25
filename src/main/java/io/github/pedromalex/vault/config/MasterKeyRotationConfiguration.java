package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.in.scheduling.MasterKeyRotationWorker;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcMasterKeyRotationRepository;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcRetiredMasterKeyRepository;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.MasterKeyRotationProgress;
import io.github.pedromalex.vault.application.RotateMasterKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.RetiredMasterKeyRepository;
import io.github.pedromalex.vault.domain.SecretRepository;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Wires the routine rotation of the master key (T3, ADR-0002): the start and every batch run in a transaction
 * together with their audit entry, and a scheduled worker carries a running rotation through. On every start, before
 * the web server accepts requests, the retired KEK keys are brought in line with the keyset just loaded.
 */
@Configuration(proxyBeanMethods = false)
public class MasterKeyRotationConfiguration {

    @Bean
    MasterKeyRotationRepository masterKeyRotationRepository(JdbcClient jdbc) {
        return new JdbcMasterKeyRotationRepository(jdbc);
    }

    @Bean
    RetiredMasterKeyRepository retiredMasterKeyRepository(JdbcClient jdbc) {
        return new JdbcRetiredMasterKeyRepository(jdbc);
    }

    @Bean
    RotateMasterKey rotateMasterKey(MasterKeyRotationRepository rotations, RetiredMasterKeyRepository retiredKeys,
            SecretRepository secrets, DataKeyWrapper wrapper, AuditTrail audit, AuditedTransactions transactions,
            @Value("${vault.kek-rotation.batch-size}") int batchSize,
            @Value("${vault.kek-rotation.destruction-grace}") Duration destructionGrace) {
        return new TransactionalRotateMasterKey(rotations, retiredKeys, secrets, wrapper, audit, batchSize,
                destructionGrace, transactions);
    }

    // Runs once every bean exists, which is before the web server starts: no request meets a key that should be
    // disabled.
    @Bean
    SmartInitializingSingleton retiredMasterKeysReconciliation(RotateMasterKey rotateMasterKey) {
        return rotateMasterKey::reconcileWithKeyset;
    }

    @Bean
    MasterKeyRotationWorker masterKeyRotationWorker(RotateMasterKey rotateMasterKey) {
        return new MasterKeyRotationWorker(rotateMasterKey);
    }

    /** Each call in its own transaction: a batch and the point it reached commit together, or not at all. */
    static final class TransactionalRotateMasterKey extends RotateMasterKey {

        private final AuditedTransactions transactions;

        TransactionalRotateMasterKey(MasterKeyRotationRepository rotations, RetiredMasterKeyRepository retiredKeys,
                SecretRepository secrets, DataKeyWrapper wrapper, AuditTrail audit, int batchSize,
                Duration destructionGrace, AuditedTransactions transactions) {
            super(rotations, retiredKeys, secrets, wrapper, audit, Clock.systemUTC(), batchSize, destructionGrace);
            this.transactions = transactions;
        }

        @Override
        public MasterKeyRotationProgress start(AuthenticatedClient admin) {
            return transactions.run(() -> super.start(admin));
        }

        @Override
        public boolean rewrapNextBatch() {
            return transactions.run(super::rewrapNextBatch);
        }

        @Override
        public void disableUnreferencedKeys() {
            transactions.run(super::disableUnreferencedKeys);
        }

        @Override
        public void reconcileWithKeyset() {
            transactions.run(super::reconcileWithKeyset);
        }
    }
}
