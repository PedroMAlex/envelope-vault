package io.github.pedromalex.vault.architecture;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The six ADR-0003 rules applied to the production code. A failure here means the code is wrong,
 * not the test: changing these rules requires explicit human approval (AGENTS.md).
 */
class ArchitectureTest {

    private static final String ROOT = "io.github.pedromalex.vault";

    private static JavaClasses production;

    @BeforeAll
    static void importProductionClasses() {
        production = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages(ROOT);
    }

    @Test
    void rule1_domainDependsOnlyOnTheJdk() {
        ArchitectureRules.domainDependsOnlyOnTheJdk(ROOT).check(production);
    }

    @Test
    void rule2_applicationDependsOnlyOnDomain() {
        ArchitectureRules.applicationDependsOnlyOnDomain(ROOT).check(production);
    }

    @Test
    void rule3_adaptersAreNeverDependedOnByInnerLayers() {
        ArchitectureRules.adaptersAreNeverDependedOnByInnerLayers(ROOT).check(production);
    }

    @Test
    void rule4_adaptersDoNotDependOnEachOther() {
        ArchitectureRules.adaptersDoNotDependOnEachOther(ROOT).check(production);
    }

    @Test
    void rule5_packagesAreFreeOfCycles() {
        ArchitectureRules.packagesAreFreeOfCycles(ROOT).check(production);
    }

    @Test
    void rule6_onlyCryptoAndKeysAdaptersUseTink() {
        ArchitectureRules.onlyCryptoAndKeysAdaptersUseTink(ROOT).check(production);
    }
}
