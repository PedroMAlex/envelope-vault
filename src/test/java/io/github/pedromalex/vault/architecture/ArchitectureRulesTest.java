package io.github.pedromalex.vault.architecture;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.lang.ArchRule;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Proves that each ADR-0003 rule actually rejects the violation it exists for, and accepts a tree
 * that follows all of them. Without this, a rule with a mistyped package pattern would pass forever
 * because it matches nothing.
 */
class ArchitectureRulesTest {

    private static final String FIXTURES = "io.github.pedromalex.archfixtures";
    private static final String COMPLIANT = FIXTURES + ".compliant";

    static Stream<Arguments> rules() {
        return Stream.of(
                rule("rule 1: domain depends only on the JDK",
                        ArchitectureRules::domainDependsOnlyOnTheJdk, "domainleak", "org.springframework"),
                rule("rule 2: application depends only on domain",
                        ArchitectureRules::applicationDependsOnlyOnDomain, "applicationleak", "org.springframework"),
                rule("rule 3: adapters are never depended on by inner layers",
                        ArchitectureRules::adaptersAreNeverDependedOnByInnerLayers, "inwardleak", "SecretEntity"),
                rule("rule 4: adapters do not depend on each other",
                        ArchitectureRules::adaptersDoNotDependOnEachOther, "adaptercoupling", "SecretRepository"),
                rule("rule 5: packages are free of cycles",
                        ArchitectureRules::packagesAreFreeOfCycles, "cycle", "Cycle detected"),
                rule("rule 6: only the crypto and keys adapters use Tink",
                        ArchitectureRules::onlyCryptoAndKeysAdaptersUseTink, "tinkleak", "com.google.crypto.tink"));
    }

    @ParameterizedTest(name = "{0} rejects its violation")
    @MethodSource("rules")
    void ruleRejectsItsViolation(String name, Function<String, ArchRule> rule, String violation, String evidence) {
        String root = FIXTURES + ".violations." + violation;

        assertThatThrownBy(() -> rule.apply(root).check(classesIn(root)))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining(evidence);
    }

    static Stream<Arguments> rulesByName() {
        return rules().map(arguments -> Arguments.of(arguments.get()[0], arguments.get()[1]));
    }

    @ParameterizedTest(name = "{0} accepts a compliant tree")
    @MethodSource("rulesByName")
    void ruleAcceptsACompliantTree(String name, Function<String, ArchRule> rule) {
        assertThatCode(() -> rule.apply(COMPLIANT).check(classesIn(COMPLIANT))).doesNotThrowAnyException();
    }

    private static Arguments rule(String name, Function<String, ArchRule> rule, String violation, String evidence) {
        return Arguments.of(name, rule, violation, evidence);
    }

    private static JavaClasses classesIn(String rootPackage) {
        return new ClassFileImporter().importPackages(rootPackage);
    }
}
