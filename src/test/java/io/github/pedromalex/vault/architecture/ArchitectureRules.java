package io.github.pedromalex.vault.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

import com.tngtech.archunit.lang.ArchRule;

/**
 * The six architecture rules of ADR-0003, built for a root package so that the same rules run
 * against the production code and against the fixtures that prove each rule can fail.
 *
 * <p>Rules that look at a single layer allow an empty layer: while the skeleton has no classes in
 * {@code domain} or {@code application}, there is nothing to check yet, and {@link ArchitectureRulesTest}
 * is what proves these rules are not vacuous.
 */
final class ArchitectureRules {

    private static final String TINK = "com.google.crypto.tink..";

    private ArchitectureRules() {
    }

    /** Rule 1: {@code domain} depends on nothing outside the JDK. */
    static ArchRule domainDependsOnlyOnTheJdk(String root) {
        return classes().that().resideInAPackage(root + ".domain..")
                .should().onlyDependOnClassesThat().resideInAnyPackage(root + ".domain..", "java..")
                .because("the domain must stay free of Spring, JPA and Tink (ADR-0003, rule 1)")
                .allowEmptyShould(true);
    }

    /** Rule 2: {@code application} depends only on {@code domain}. */
    static ArchRule applicationDependsOnlyOnDomain(String root) {
        return classes().that().resideInAPackage(root + ".application..")
                .should().onlyDependOnClassesThat()
                .resideInAnyPackage(root + ".application..", root + ".domain..", "java..")
                .because("use cases see only the domain; transactions come from config (ADR-0003, rule 2)")
                .allowEmptyShould(true);
    }

    /** Rule 3: adapters may depend on {@code application} and {@code domain}, never the reverse. */
    static ArchRule adaptersAreNeverDependedOnByInnerLayers(String root) {
        return noClasses().that().resideInAnyPackage(root + ".domain..", root + ".application..")
                .should().dependOnClassesThat().resideInAPackage(root + ".adapters..")
                .because("dependencies point inwards (ADR-0003, rule 3)")
                .allowEmptyShould(true);
    }

    /** Rule 4: adapters do not depend on each other. */
    static ArchRule adaptersDoNotDependOnEachOther(String root) {
        return slices().matching(root + ".adapters.(*).(*)..")
                .should().notDependOnEachOther()
                .because("each adapter talks to the core, not to another adapter (ADR-0003, rule 4)")
                .allowEmptyShould(true);
    }

    /** Rule 5: no cycles between packages. */
    static ArchRule packagesAreFreeOfCycles(String root) {
        return slices().matching(root + ".(**)")
                .should().beFreeOfCycles()
                .because("cycles make layers impossible to reason about (ADR-0003, rule 5)")
                .allowEmptyShould(true);
    }

    /** Rule 6: only the crypto and keys adapters may use Google Tink. */
    static ArchRule onlyCryptoAndKeysAdaptersUseTink(String root) {
        return noClasses().that()
                .resideOutsideOfPackages(root + ".adapters.out.crypto..", root + ".adapters.out.keys..")
                .should().dependOnClassesThat().resideInAPackage(TINK)
                .because("cryptography lives behind ports, in two adapters only (ADR-0003, rule 6; ADR-0001)")
                .allowEmptyShould(true);
    }
}
