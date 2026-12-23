package com.detectany.identity

/** Synthetic protocol input shared by JVM and instrumentation tests only. */
object ReplayFixture {
    const val marker = "example.fixture.MarkerQ73ModuleLoader"
    private val empty = Read.missing(ReadState.ABSENT)
    val nodes = listOf(
        LoaderNode(1, Read.of("fixture.Boot"), empty, Read.of(1)),
        LoaderNode(2, Read.of("fixture.PlatformLoader"), Read.of(1), Read.of(1)),
        LoaderNode(3, Read.of(marker), Read.of(2), Read.of(2)),
    )
    val roots = Role.entries.associateWith { role ->
        Read.of(when (role) {
            Role.PAGE_CLASS, Role.PAGE_CONTEXT -> 3
            Role.PLATFORM, Role.SYSTEM -> 1
            else -> 2
        })
    }
    val manifest = ManifestFacts(Read.of("demo"), ReadState.VALUE,
        listOf(Declaration("demo.Shortcut", "demo:ui", "demo.Activity")), emptySet())

    fun facts(
        graph: LoaderGraph = LoaderGraph(roots, nodes),
        process: Read<String> = Read.of("demo:ui"),
        declaration: ManifestFacts = manifest,
        module: Read<ModuleFacts> = Read.missing(ReadState.NOT_APPLICABLE),
        major: Int = 1, minor: Int = 0, tier: Int = 2,
    ) = RuntimeFacts(33, tier, graph, process, Read.of("demo.Activity"), Read.of("demo.Shortcut"),
        declaration, module, 42, major, minor)

    fun replay(): String {
        var calls = 0
        val input = facts().also { calls++ }
        val rules = Rules(2, setOf(marker))
        val first = interpret(input, Rules())
        val second = interpret(input, rules)
        val third = interpret(input, rules, Baseline(8, 42, "demo", setOf(marker)))
        check(calls == 1 && input.graph.nodes.last().implementationClassName.value == marker)
        check(first == interpret(input, Rules()))
        check(first.features.last() == LoaderFeature(3, Relation.DIFFERENT, Origin.NON_PLATFORM, Feature.UNKNOWN))
        check(second.features.last().feature == Feature.EXTENSION && second.loader.verdict == Verdict.UNKNOWN)
        check(third.complete && third.loader.verdict == Verdict.MATCH && third.component.reason == Reason.ALIAS)
        check(first.process.reason == Reason.DECLARED_PROCESS && first.source(Role.PAGE_CLASS, Role.PAGE_CONTEXT) == Source.SHARED)
        return listOf(first, second, third).joinToString("|") {
            listOf(it.protocol, it.engine, it.rules, it.baseline, it.baselineVersion, it.features.last().ref,
                it.loader.reason, it.summary, it.complete).joinToString("/")
        }
    }

    const val expected = "1.0/1/1/MISSING/null/3/UNRECOGNIZED/UNKNOWN/false|" +
        "1.0/1/2/MISSING/null/3/UNVERIFIED/UNKNOWN/false|1.0/1/2/AVAILABLE/8/3/EXTENSION/NO_DIFFERENCE/true"
}
