#!/usr/bin/env python3
"""
Boot test for PMP cells (phase 2): hart 3 must lock its cell layout, and
hostile programs run in it must be contained by hardware (PMP), the
instruction verifier and the watchdog. Non-zero exit status on failure.
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import redsea_injector  # noqa: E402
import yesos_harness as harness  # noqa: E402

failures = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        failures.append(label)


def hq(body):
    return b"I64 f(I64 x) {\n" + body + b"\n}\n"


def decls(n, prefix=b"v"):
    return b"".join(b"I64 %s%d;\n" % (prefix, i) for i in range(n))


# Files that must end in a compile error, the words it has to contain, and a live kernel. Each one
# used to hang hart 0, overflow its 64 KiB stack, write outside the compiler's tables, or quietly
# produce code that does something else than the source says.
REJECTED = [
    ("HANG.HQ", b"U0 Main() { ) }\nMain();\n", "syntax error"),
    ("HANGARG.HQ", b"I64 f(I64 x) { return max(1, f(;)); }\n", "syntax error"),
    ("HANGPAR.HQ", b"U0 Main(@) { }\nMain();\n", "syntax error"),
    ("DEEPPAR.HQ", b"U0 Main() { I64 x = " + b"(" * 3000 + b"1" + b")" * 3000 + b"; }\nMain();\n", "nested too deeply"),
    ("DEEPUN.HQ", hq(b"return " + b"-" * 9000 + b"1;"), "nested too deeply"),
    ("DEEPCALL.HQ", hq(b"return " + b"clz(" * 3000 + b"1" + b")" * 3000 + b";"), "nested too deeply"),
    ("DEEPBLK.HQ", hq(b"{" * 9000 + b"}" * 9000), "nested too deeply"),
    ("DEEPIF.HQ", hq(b"if (x) " * 3000 + b"x = 1;"), "nested too deeply"),
    ("DEEPFOR.HQ", hq(b"for (;;) " * 3000 + b"x = 1;"), "nested too deeply"),
    ("LOCALS.HQ", b"U0 Main() {\n" + decls(64, b"a") + b"I64 zzzzzzzz;\nI64 q;\n}\nMain();\n", "too many locals"),
    ("PARAMS.HQ", b"I64 f(" + b",".join(b"I64 p%d" % i for i in range(66)) + b") { return 0; }\n", "too many locals"),
    ("ARRAY.HQ", hq(b"U8 a[4096];\nreturn 0;"), "too many locals"),
    ("ARRAYLOC.HQ", hq(b"U8 a[4096];\nI64 b;\nreturn 0;"), "too many locals"),
    ("ARRAYBIG.HQ", hq(b"U8 a[99999999999999999999999999];\nreturn 0;"), "too many locals"),
    ("VECLOC.HQ", b"I64 f(I64 d) {\n" + decls(63) + b"for (i = 0; i < 8; i++) { d[i] = d[i] + d[i]; }\nreturn 0;\n}\n", "too many locals"),
    ("RETURNS.HQ", hq(b"if (x) return 1;\n" * 65 + b"return 0;"), "too many return"),
    ("LONGSTR.HQ", hq(b'kprintf("' + b"a" * 200 + b'");\nreturn 0;'), "string too long"),
    ("FARBR.HQ", hq(b"if (x) {\n" + b"x = x + 1;\n" * 600 + b"}\nreturn x;"), "branch too far"),
    ("BIGCODE.HQ", hq(b"x = x + 1;\n" * 9000 + b") return x;"), "too large"),
]

# Just inside the same bounds: these compile and give the right answer.
ACCEPTED = [
    ("OK64.HQ", b"I64 f(I64 x) {\n" + decls(63) + b"".join(b"v%d = %d;\n" % (i, i + 1) for i in range(63))
     + b"x = 0;\n" + b"".join(b"x = x + (v%d * 1);\n" % i for i in range(63)) + b"return x + g();\n}\nI64 g() { return 1000; }\nf(0);\n", "3016"),
    ("OKDEEP.HQ", hq(b"return " + b"(" * 60 + b"x" + b")" * 60 + b";"), "7"),
    ("OKNEG.HQ", hq(b"return " + b"- " * 60 + b"x;"), "7"),
    ("OKNEST.HQ", hq(b"if (x) { " * 30 + b"return 5;" + b" }" * 30 + b"\nreturn 0;"), "5"),
    ("OKELSE.HQ", hq(b"".join(b"if (x == %d) return %d;\nelse " % (i, i + 100) for i in range(40))
     + b"".join(b"if (x == %d) { x = %d; }\nelse " % (i, i + 200) for i in range(40, 300)) + b"{ x = 1; }\nreturn x;"), "107"),
    ("OKELSE2.HQ", hq(b"".join(b"if (x == %d) { x = %d; }\nelse " % (i, i + 200) for i in range(150)) + b"{ x = 1; }\nreturn x;"), "207"),
    ("OKRET.HQ", hq(b"if (x == 99) return 1;\n" * 63 + b"return 12;"), "12"),
    ("OKSTR.HQ", hq(b'kprintf("' + b"s" * 126 + b'");\nreturn 3;'), "3"),
    ("OKARR.HQ", hq(b"U8 a[400];\nI64 y = 4;\nreturn y;"), "4"),
]


def bounds_vm(tmpdir, n):
    disk = os.path.join(tmpdir, f"bounds{n}.img")
    shutil.copyfile(harness.SRC_DISK, disk)
    for name, src, _ in REJECTED + ACCEPTED:
        check_inject = redsea_injector.inject_bytes(disk, src, "HOME/" + name)
        if not check_inject:
            check(False, f"inject {name}")
    deep = b"x = " + b"(" * 3000 + b"1" + b")" * 3000 + b";\n"
    redsea_injector.inject_bytes(disk, deep, "HOME/IDEEP.HQ")
    vm = harness.YesOS(disk, 40000 + (os.getpid() + 3 + n) % 20000)
    return vm if vm.wait_for("YesOS [", 90) else None


def alive(vm):
    m = vm.send("cell run /HOME/OKNEST.HQ 1", 0)
    return vm.wait_for("[CELL] result = 5", 10, m)


def compiler_bounds(tmpdir):
    """The compiler runs on hart 0 with full privileges: nothing in a source file may stop it."""
    n = 0
    vm = bounds_vm(tmpdir, n)
    check(vm is not None, "the bounds disk boots")
    try:
        for name, _, words in REJECTED:
            m = vm.send(f"cell run /HOME/{name}", 0)
            got = vm.wait_for("[CELL] ", 15, m)
            time.sleep(0.5)
            text = vm.since(m).split("[CELL] ")[-1].strip()
            check(got and "compile" in text and words in text, f"{name}: compile error '{words}' ({text[:90]})")
            live = got and alive(vm) and "RISC-V EXCEPTION" not in vm.output()
            check(live, f"{name}: the kernel is alive after it")
            if not live:
                vm.stop()
                n += 1
                vm = bounds_vm(tmpdir, n)
        for name, _, value in ACCEPTED:
            m = vm.send(f"cell run /HOME/{name} 7", 0)
            got = vm.wait_for("[CELL] ", 15, m)
            time.sleep(0.5)
            check(got and f"[CELL] result = {value}" in vm.since(m), f"{name}: compiles, result {value} ({vm.since(m)[-70:]!r})")
            if not got:
                vm.stop()
                n += 1
                vm = bounds_vm(tmpdir, n)
        # The console's interpreter is the fallback of the native expression compiler: bounded too.
        m = vm.send("hq nosuchfn(@)", 0)
        check(vm.wait_for("[JIT ERROR] syntax error", 10, m), "interpreter: an argument that does not parse is an error, not a hang")
        check(alive(vm), "interpreter: the kernel is alive after it")
        m = vm.send("hq /HOME/IDEEP.HQ", 0)
        check(vm.wait_for("nested too deeply", 15, m), "interpreter: 3000 parentheses are refused")
        check(alive(vm) and "RISC-V EXCEPTION" not in vm.output(), "interpreter: the kernel is alive after it")
        vm.send("hq I64 a = 1;", 1)
        m = vm.send("hq if (" + "a+" * 59 + 'a) { kprintf("LONGOK"); }', 0)
        check(vm.wait_for("LONGOK", 15, m) and "RISC-V EXCEPTION" not in vm.output() and alive(vm),
              "an expression too long for the native scratch buffer is not run half-compiled: the interpreter answers")
    finally:
        vm.stop()


def main():
    tmpdir = tempfile.mkdtemp(prefix="yesos_cells_")
    disk = os.path.join(tmpdir, "disk.img")
    shutil.copyfile(harness.SRC_DISK, disk)
    vm = harness.YesOS(disk, 40000 + os.getpid() % 20000)
    try:
        check(vm.wait_for("YesOS [", 90), "system boots")
        out = vm.output()
        check("PMP cell on hart 3: locked" in out, "hart 3 locked its cell layout and the readback verified")
        check("FATAL" not in out and "RISC-V EXCEPTION" not in out, "no faults during boot")

        m = vm.send("cell test", 12)
        res = vm.since(m)
        check("ALL HOSTILE PROGRAMS CONTAINED" in res, "cell security self-test")
        npass = res.count("[PASS]")
        check(npass == 31 and "[FAIL]" not in res, f"self-test: {npass}/31 checks")
        check("hello from an isolated cell, x=42" in res, "cell output arrives through the RPC")
        check("<pointer outside cell refused>" in res, "kernel pointer passed to print is refused")
        check("KERNEL-SECRET" not in res, "kernel secret never printed")

        m = vm.send("write /HOME/SQ.HQ I64 sq(I64 x) { return x * x + 1; }", 3)
        m = vm.send("cell run /HOME/SQ.HQ 12", 4)
        check("[CELL] result = 145" in vm.since(m), "cell run executes a HolyQ file in the cell")

        # doc_set (RPC 7) is the product's: with no doc hook set (the self-test image has none) it is refused and does nothing
        m = vm.send('write /HOME/DS.HQ U0 Main() { kprintf("DS %d", doc_set("a", "b")); } Main();', 3)
        m = vm.send("cell run /HOME/DS.HQ", 4)
        check("DS -1" in vm.since(m), "doc_set with no hook set returns -1 and does nothing")

        m = vm.send("pmp test", 3)
        check("ALL PROBES MATCH THE POLICY" in vm.since(m), "kernel PMP self-test still passes")
        time.sleep(1)
    finally:
        vm.stop()
    try:
        compiler_bounds(tmpdir)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED")
        sys.exit(1)
    print("All checks passed")


if __name__ == "__main__":
    main()
