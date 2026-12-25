package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.in.scheduling.MasterKeyRotationWorker;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcMasterKeyRotationRepository;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.AuthenticatedClient;
import io.github.pedromalex.vault.application.MasterKeyRotationProgress;
import io.github.pedromalex.vault.application.RotateMasterKey;
import io.github.pedromalex.vault.domain.DataKeyWrapper;
import io.github.pedromalex.vault.domain.MasterKeyRotationRepository;
import io.github.pedromalex.vault.domain.SecretRepository;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Wires the routine rotation of the master key (T3, ADR-0002): the start and every batch run in a transaction
 * together with their audit entry, and a scheduled worker carries a running rotation through.
 */
@Configuration(proxyBeanMethods = false)
public class MasterKeyRotationConfiguration {

    @Bean
    MasterKeyRotationRepository masterKeyRotationRepository(JdbcClient jdbc) {
        return new JdbcMasterKeyRotationRepository(jdbc);
    }

    @Bean
    RotateMasterKey rotateMasterKey(MasterKeyRotationRepository rotations, SecretRepository secrets,
            DataKeyWrapper wrapper, AuditTrail audit, AuditedTransactions transactions,
            @Value("${vault.kek-rotation.batch-size}") int batchSize) {
        return new TransactionalRotateMasterKey(rotations, secrets, wrapper, audit, batchSize, transactions);
    }

    @Bean
    MasterKeyRotationWorker masterKeyRotationWorker(RotateMasterKey rotateMasterKey) {
        return new MasterKeyRotationWorker(rotateMasterKey);
    }

    /** Each call in its own transaction: a batch and the point it reached commit together, or not at all. */
    static final class TransactionalRotateMasterKey extends RotateMasterKey {

        private final AuditedTransactions transactions;

        TransactionalRotateMasterKey(MasterKeyRotationRepository rotations, SecretRepository secrets, DataKeyWrapper wrapper,
                AuditTrail audit, int batchSize, AuditedTransactions transactions) {
            super(rotations, secrets, wrapper, audit, Clock.systemUTC(), batchSize);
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
    }
}
