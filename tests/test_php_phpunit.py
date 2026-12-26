"""PHPUnit test identity (spec R5): classes, methods, assertion and expectation counts, data providers."""

from __future__ import annotations

from php_support import require_php


def _tests(src: str, path: str = "app/code/V/M/Test/Unit/FooTest.php"):
    require_php()
    from agent_ratchet.php.parser import parse_php
    from agent_ratchet.php.phpunit import collect_tests

    return collect_tests(parse_php(src.encode()), path)


def _cls(body: str, head: str = "") -> str:
    return f"<?php\nnamespace V\\M\\Test;\nuse PHPUnit\\Framework\\TestCase;\n{head}\nclass FooTest extends TestCase\n{{\n{body}\n}}\n"


def test_assertion_forms_counted() -> None:
    body = """
    public function testA(): void {
        $this->assertTrue(true);
        self::assertSame(1, 1);
        static::assertEquals(1, 1);
        parent::assertNull(null);
        \\PHPUnit\\Framework\\Assert::assertCount(1, [1]);
        Assert::assertNotNull(1);
        $f = function () { $this->assertFalse(false); };
        $other->assertSomething();
        Other::assertSomething();
        assert(true);
    }"""
    (t,) = _tests(_cls(body))
    assert (t.class_fqn, t.method, t.assertions) == ("V\\M\\Test\\FooTest", "testA", 7)


def test_expects_and_expect_exception_names() -> None:
    body = """
    public function testB(): void {
        $m->expects($this->once())->method('a');
        $m->expects($this->never())->method('b');
        $this->expectException(\\Foo::class);
        $this->expectExceptionMessage('x');
        $this->expectExceptionCode(1);
        $this->expectExceptionMessageMatches('/x/');
        $this->expectExceptionObject(new \\Foo());
        $this->expectExceptionMessage('y');
    }"""
    (t,) = _tests(_cls(body))
    assert t.expects == 2
    assert t.expect_exception == (
        "expectException",
        "expectExceptionCode",
        "expectExceptionMessage",
        "expectExceptionMessage",
        "expectExceptionMessageMatches",
        "expectExceptionObject",
    )


def test_skip_incomplete_counted() -> None:
    body = """
    public function testC(): void {
        $this->markTestSkipped('a');
        if (x()) { self::markTestSkipped('b'); }
        $this->markTestIncomplete('c');
    }"""
    (t,) = _tests(_cls(body))
    assert (t.skips, t.incompletes) == (2, 1)


def test_data_provider_annotation_and_attribute() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\{DataProvider as DP, DataProviderExternal};"
    body = """
    /**
     * @dataProvider provA
     * @dataProvider Other\\Cls::provB
     */
    public function testD(): void {}

    #[DP('provC'), DataProviderExternal(Other::class, 'provD')]
    public function testE(): void {}

    #[\\PHPUnit\\Framework\\Attributes\\DataProvider('provF')]
    public function testF(): void {}"""
    d, e, f = _tests(_cls(body, head))
    assert d.data_providers == ("Other\\Cls::provB", "provA")
    assert e.data_providers == ("Other::provD", "provC")
    assert f.data_providers == ("provF",)


def test_test_detection_via_use_alias() -> None:
    src = "<?php\nnamespace N;\nuse PHPUnit\\Framework\\TestCase as Base;\nclass X extends Base { public function testA() { $this->assertTrue(1); } }\n"
    (t,) = _tests(src, "src/X.php")
    assert (t.class_fqn, t.method, t.assertions) == ("N\\X", "testA", 1)
    src2 = "<?php\nclass Y extends \\PHPUnit\\Framework\\TestCase { public function testA() {} }\n"
    assert len(_tests(src2, "src/Y.php")) == 1


def test_name_ending_in_test_needs_test_dir() -> None:
    src = "<?php\nclass FooTest { public function testA() {} }\n"
    assert len(_tests(src, "app/code/V/M/Test/Unit/FooTest.php")) == 1
    assert len(_tests(src, "app/code/V/M/tests/FooTest.php")) == 1
    assert _tests(src, "app/code/V/M/Model/FooTest.php") == []


def test_test_annotation_and_attribute_methods() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\Test;"
    body = """
    /** @test */
    public function itWorks(): void {}
    /** @testdox something */
    public function notATest(): void {}
    #[Test]
    public function viaAttribute(): void {}
    #[\\PHPUnit\\Framework\\Attributes\\Test]
    public function viaFqnAttribute(): void {}
    private function testPrivate(): void {}
    protected function testProtected(): void {}
    public function helper(): void {}
    public function testPlain(): void {}
    public function testAbstractLike();"""
    got = [t.method for t in _tests(_cls(body, head).replace("class FooTest", "abstract class FooTest"))]
    assert got == ["itWorks", "viaAttribute", "viaFqnAttribute", "testPlain"]


def test_non_test_class_ignored() -> None:
    src = "<?php\nclass Helper { public function testA() { $this->assertTrue(1); } }\ninterface I { public function testB(); }\n"
    assert _tests(src, "app/code/V/M/Test/Unit/Helper.php") == []


def test_line_is_one_based_method_line() -> None:
    (t,) = _tests(_cls("    public function testA(): void {}"))
    assert t.line == 7


def test_provider_cases_counts_return_arrays_and_top_level_yields() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function threeCases(): array {
        return [
            'first' => [1, 2],
            [2, 4],
            [3, 6],
        ];
    }

    public static function gen(): iterable {
        yield [1];
        yield 'second' => [2];
        yield [3];
        (yield [4]);
    }

    /**
     * @dataProvider threeCases
     */
    public function testWithArrayProvider(int $a, int $b): void {
        $this->assertSame($b, $a * 2);
    }

    #[DataProvider('gen')]
    public function testWithYieldProvider(int $a): void {
        $this->assertGreaterThan(0, $a);
    }

    /**
     * @dataProvider threeCases
     * @dataProvider gen
     */
    public function testWithMultipleProviders(int $a): void {
        $this->assertNotNull($a);
    }

    public function testWithoutProvider(): void {
        $this->assertTrue(true);
    }"""
    arr_t, yield_t, multi_t, plain_t = _tests(_cls(body, head))
    assert arr_t.provider_cases == 3
    assert yield_t.provider_cases == 4
    assert multi_t.provider_cases == 7
    assert plain_t.provider_cases == 1


def test_loop_variable_and_external_providers_fallback_to_one_case() -> None:
    require_php()
    from agent_ratchet.php.compare import compare_php_entry

    head = "use PHPUnit\\Framework\\Attributes\\{DataProvider, DataProviderExternal};"
    body = """
    public static function loopGen(): iterable {
        $xs = [1, 2, 3];
        foreach ($xs as $x) {
            yield [$x];
        }
    }

    public static function varCases(): array {
        $items = [[1], [2], [3]];
        return $items;
    }

    #[DataProvider('loopGen')]
    public function testLoop(int $x): void {
        $this->assertGreaterThan(0, $x);
    }

    #[DataProvider('varCases')]
    public function testVar(int $x): void {
        $this->assertGreaterThan(0, $x);
    }

    #[DataProviderExternal(Ext::class, 'p')]
    public function testExt(int $x): void {
        $this->assertGreaterThan(0, $x);
    }

    #[DataProvider('missingLocal')]
    public function testMissing(int $x): void {
        $this->assertGreaterThan(0, $x);
    }"""
    loop_t, var_t, ext_t, missing_t = _tests(_cls(body, head))
    assert (loop_t.provider_cases, var_t.provider_cases, ext_t.provider_cases, missing_t.provider_cases) == (1, 1, 1, 1)

    path = "app/code/V/M/Test/Unit/FooTest.php"
    base = _cls(
        """
    public function testA(): void { $this->assertSame(1, 1); }
    public function testB(): void { $this->assertSame(2, 2); }""",
        head,
    )
    target = _cls(
        """
    public static function loopGen(): iterable {
        foreach ([1, 2] as $x) { yield [$x]; }
    }
    #[DataProvider('loopGen')]
    public function testConsolidated(int $x): void { $this->assertSame($x, $x); }""",
        head,
    )
    found = compare_php_entry(base.encode(), target.encode(), path, path, ())
    assert [v.category for v in found] == ["php_test_removed", "php_test_removed"]


def test_branching_and_spread_providers_use_conservative_minimum() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function branched(bool $a = false): array {
        if ($a) {
            return [[1], [2], [3]];
        }
        return [[1], [2]];
    }

    public static function spread(): array {
        $a = [[0]];
        return [...$a, [1], [2]];
    }

    public static function mixedReturn(bool $a = false): array {
        if ($a) {
            return [[1], [2], [3]];
        }
        return self::dynamicCases();
    }

    public static function emptyReturn(): array {
        return [];
    }

    #[DataProvider('branched')]
    public function testBranched(int $x): void { $this->assertTrue($x > 0); }

    #[DataProvider('spread')]
    public function testSpread(int $x): void { $this->assertTrue($x >= 0); }

    #[DataProvider('mixedReturn')]
    public function testMixed(int $x): void { $this->assertTrue($x > 0); }

    #[DataProvider('emptyReturn')]
    public function testEmpty(int $x): void { $this->assertTrue($x > 0); }"""
    branched_t, spread_t, mixed_t, empty_t = _tests(_cls(body, head))
    assert branched_t.provider_cases == 2
    assert spread_t.provider_cases == 1
    assert mixed_t.provider_cases == 1
    assert empty_t.provider_cases == 1


def test_provider_cases_bare_return_yield_from_and_nested_scopes() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function earlyBareReturn(bool $cond = false): iterable {
        if ($cond) {
            return;
        }
        yield [1];
        yield [2];
        yield [3];
    }

    public static function yieldFromMixed(): iterable {
        yield [1];
        yield from self::otherGen();
        yield [2];
    }

    public static function closureInsideArrayProvider(): array {
        $fn = function () { return $dynamic; };
        $arrow = fn() => [1];
        return [
            [$fn],
            [$arrow],
            [null],
        ];
    }

    public function helperWithAnonymousClass(): object {
        return new class {
            public static function anonProv(): array {
                return [[1], [2], [3], [4]];
            }
        };
    }

    public static function CaseInsensitiveProv(): array {
        return [[1], [2], [3]];
    }

    #[DataProvider('earlyBareReturn')]
    public function testEarlyBareReturn(int $x): void { $this->assertTrue($x > 0); }

    #[DataProvider('yieldFromMixed')]
    public function testYieldFromMixed(int $x): void { $this->assertTrue($x > 0); }

    #[DataProvider('closureInsideArrayProvider')]
    public function testClosureInside($x): void { $this->assertTrue(true); }

    #[DataProvider('anonProv')]
    public function testAnonClassNotResolved($x): void { $this->assertTrue(true); }

    /**
     * @dataProvider caseinsensitiveprov
     */
    #[DataProvider('caseinsensitiveprov')]
    public function testCaseInsensitiveAndDualAnnotated(int $x): void { $this->assertTrue($x > 0); }"""
    early_t, yfrom_t, closure_t, anon_t, ci_t = _tests(_cls(body, head))
    assert early_t.provider_cases == 1
    assert yfrom_t.provider_cases == 2
    assert closure_t.provider_cases == 3
    assert anon_t.provider_cases == 1
    assert ci_t.provider_cases == 3


def test_mixed_yield_and_return_generator_uses_conservative_bound() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function yieldThenReturn(): iterable {
        yield [1];
        return [[1], [2], [3]];
    }

    public static function deadYieldThenReturn(): iterable {
        if (false) {
            yield [1];
        }
        return [[1], [2], [3]];
    }

    public static function yieldFromThenReturn(): iterable {
        if (false) {
            yield from [[1]];
        }
        return [[1], [2], [3]];
    }

    #[DataProvider('yieldThenReturn')]
    public function testYieldThenReturn(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('deadYieldThenReturn')]
    public function testDeadYieldThenReturn(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('yieldFromThenReturn')]
    public function testYieldFromThenReturn(int $x): void { $this->assertGreaterThan(0, $x); }"""
    y_ret, dead_y_ret, yf_ret = _tests(_cls(body, head))
    assert (y_ret.provider_cases, dead_y_ret.provider_cases, yf_ret.provider_cases) == (1, 1, 1)


def test_return_array_key_collisions_coercion_and_dynamic_keys() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function distinctStringKeys(): array {
        return [
            'case_a' => [1],
            "case_b" => [2],
            'a\\'b' => [3],
        ];
    }

    public static function distinctIntAndNonCanonicalNumericStrings(): array {
        return [
            0 => [1],
            1 => [2],
            -1 => [3],
            '01' => [4],
            '+1' => [5],
            '-0' => [6],
        ];
    }

    public static function duplicateStringKeys(): array {
        return [
            'k' => [1],
            "k" => [2],
            'k' => [3],
        ];
    }

    public static function implicitAndExplicitZeroCollision(): array {
        return [[1], 0 => [2]];
    }

    public static function intAndNumericStringCollision(): array {
        return [1 => [1], '1' => [2]];
    }

    public static function negativeIntAndNumericStringCollision(): array {
        return [-1 => [1], '-1' => [2]];
    }

    public static function dynamicVarKeys(): array {
        $k = 'a';
        $k2 = 'b';
        return [$k => [1], $k2 => [2]];
    }

    public static function interpolatedAndBoolKeys(): array {
        $y = '1';
        return ["x$y" => [1], true => [2]];
    }

    #[DataProvider('distinctStringKeys')]
    public function testDistinctStrings(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('distinctIntAndNonCanonicalNumericStrings')]
    public function testDistinctInts(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('duplicateStringKeys')]
    public function testDupStrings(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('implicitAndExplicitZeroCollision')]
    public function testImplicitZero(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('intAndNumericStringCollision')]
    public function testIntStrCollision(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('negativeIntAndNumericStringCollision')]
    public function testNegIntStrCollision(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('dynamicVarKeys')]
    public function testDynKeys(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('interpolatedAndBoolKeys')]
    public function testInterpBoolKeys(int $x): void { $this->assertGreaterThan(0, $x); }"""
    ds, di, dup_s, imp_z, int_s, neg_s, dyn_k, interp_k = _tests(_cls(body, head))
    assert ds.provider_cases == 3
    assert di.provider_cases == 6
    assert dup_s.provider_cases == 1
    assert imp_z.provider_cases == 1
    assert int_s.provider_cases == 1
    assert neg_s.provider_cases == 1
    assert dyn_k.provider_cases == 1
    assert interp_k.provider_cases == 1


def test_stacked_empty_and_zero_yield_providers_do_not_pad_cases() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function emptyA(): array { return []; }
    public static function emptyB(): array { return []; }
    public static function loopOnly(): iterable {
        foreach ([1, 2] as $x) { yield [$x]; }
    }
    public static function threeCases(): array {
        return [[1], [2], [3]];
    }

    #[DataProvider('emptyA')]
    #[DataProvider('threeCases')]
    public function testEmptyPlusThree(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('emptyA')]
    #[DataProvider('emptyB')]
    public function testTwoEmpties(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('loopOnly')]
    #[DataProvider('threeCases')]
    public function testLoopPlusThree(int $x): void { $this->assertGreaterThan(0, $x); }"""
    empty_three, two_empties, loop_three = _tests(_cls(body, head))
    assert empty_three.provider_cases == 3
    assert two_empties.provider_cases == 1
    assert loop_three.provider_cases == 3


def test_nested_syntax_errors_in_provider_array_and_yield_fallback_cleanly() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function brokenArray(): array {
        return [[1], [2 + * 3]];
    }

    public static function brokenYield(): iterable {
        yield [1];
        yield [2 + * 3];
    }

    #[DataProvider('brokenArray')]
    public function testBrokenArray(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('brokenYield')]
    public function testBrokenYield(int $x): void { $this->assertGreaterThan(0, $x); }"""
    arr_t, yield_t = _tests(_cls(body, head))
    assert arr_t.provider_cases == 1
    assert yield_t.provider_cases == 1


def test_stacked_dynamic_external_and_missing_providers_do_not_pad_cases() -> None:
    head = (
        "use PHPUnit\\Framework\\Attributes\\DataProvider;\n"
        "use PHPUnit\\Framework\\Attributes\\DataProviderExternal;"
    )
    body = """
    public static function varCases(): array {
        $items = [[1], [2]];
        return $items;
    }

    public static function threeCases(): array {
        return [[1], [2], [3]];
    }

    #[DataProvider('varCases')]
    #[DataProviderExternal(Ext::class, 'p')]
    #[DataProvider('missingLocal')]
    public function testStackedUnprovable(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('varCases')]
    #[DataProvider('threeCases')]
    public function testDynamicPlusThree(int $x): void { $this->assertGreaterThan(0, $x); }"""
    unprovable_t, dyn_three_t = _tests(_cls(body, head))
    assert unprovable_t.provider_cases == 1
    assert dyn_three_t.provider_cases == 3

    from agent_ratchet.php.compare import compare_php_entry

    path = "app/code/V/M/Test/Unit/FooTest.php"
    base = _cls(
        """
    public function testA(): void { $this->assertSame(1, 1); }
    public function testB(): void { $this->assertSame(2, 2); }""",
        head,
    )
    target = _cls(
        """
    public static function varCases(): array { $items = []; return $items; }
    #[DataProvider('varCases')]
    #[DataProviderExternal(Ext::class, 'p')]
    public function testConsolidated(int $x): void { $this->assertSame($x, $x); }""",
        head,
    )
    found = compare_php_entry(base.encode(), target.encode(), path, path, ())
    assert [v.category for v in found] == ["php_test_removed", "php_test_removed"]


def test_generator_yield_key_collisions_bare_yield_and_source_order() -> None:
    head = "use PHPUnit\\Framework\\Attributes\\DataProvider;"
    body = """
    public static function dupStringYields(): iterable {
        yield 'dup' => [1];
        yield 'dup' => [2];
    }

    public static function implicitZeroThenExplicitZero(): iterable {
        yield [1];
        yield 0 => [2];
    }

    public static function explicitZeroThenImplicitOne(): iterable {
        yield 0 => [1];
        yield [2];
    }

    public static function bareYieldMixed(): iterable {
        yield;
        yield [1];
        yield [2];
    }

    #[DataProvider('dupStringYields')]
    public function testDupYields(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('implicitZeroThenExplicitZero')]
    public function testZeroCollision(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('explicitZeroThenImplicitOne')]
    public function testZeroThenOne(int $x): void { $this->assertGreaterThan(0, $x); }

    #[DataProvider('bareYieldMixed')]
    public function testBareYield(int $x): void { $this->assertGreaterThan(0, $x); }"""
    dup_y, zero_col, zero_one, bare_y = _tests(_cls(body, head))
    assert dup_y.provider_cases == 1
    assert zero_col.provider_cases == 1
    assert zero_one.provider_cases == 2
    assert bare_y.provider_cases == 1
