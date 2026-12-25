package io.github.pedromalex.vault.config;

import io.github.pedromalex.vault.adapters.in.scheduling.AuditCheckpointPublisher;
import io.github.pedromalex.vault.adapters.out.crypto.TinkAuditMacs;
import io.github.pedromalex.vault.adapters.out.persistence.JdbcAuditChainRepository;
import io.github.pedromalex.vault.application.AuditCheckpoints;
import io.github.pedromalex.vault.application.AuditTrail;
import io.github.pedromalex.vault.application.SearchAuditTrail;
import io.github.pedromalex.vault.domain.AuditChainRepository;
import io.github.pedromalex.vault.domain.AuditKeyset;
import io.github.pedromalex.vault.domain.AuditMacs;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Wires the audit trail (T6, ADR-0004). Its keyset comes from {@link KeysConfiguration}, which reads it while
 * the application starts. Scheduling is switched on here because the checkpoint in the log is the only
 * scheduled work of the vault.
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
public class AuditConfiguration {

    @Bean
    AuditMacs auditMacs(AuditKeyset keyset) {
        return new TinkAuditMacs(keyset);
    }

    @Bean
    AuditChainRepository auditChainRepository(JdbcClient jdbc) {
        return new JdbcAuditChainRepository(jdbc);
    }

    @Bean
    AuditTrail auditTrail(AuditChainRepository chain, AuditMacs macs) {
        return new AuditTrail(chain, macs, Clock.systemUTC());
    }

    @Bean
    SearchAuditTrail searchAuditTrail(AuditChainRepository chain) {
        return new SearchAuditTrail(chain);
    }

    @Bean
    AuditCheckpoints auditCheckpoints(AuditChainRepository chain, AuditMacs macs) {
        return new AuditCheckpoints(chain, macs);
    }

    @Bean
    AuditCheckpointPublisher auditCheckpointPublisher(AuditCheckpoints checkpoints) {
        return new AuditCheckpointPublisher(checkpoints);
    }

    @Bean
    AuditedTransactions auditedTransactions(TransactionTemplate transactions) {
        return new AuditedTransactions(transactions);
    }
}
