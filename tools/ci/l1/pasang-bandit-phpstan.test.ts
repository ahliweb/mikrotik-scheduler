import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bacaPin, PIN_BAWAAN, sha256Bytes, type BerkasPin } from "./pasang-alat-l1";
import {
  argvBandit,
  argvPhpstan,
  cariBandit,
  cariPhpstan,
  cariPython,
  digestPohon,
  KODE_JALAN_BANDIT,
  lingkunganPip,
  nilaiStatusGpg,
  PHPSTAN_LEVEL_BAWAAN,
  pasangBandit,
  pasangPhpstan,
  periksaPinBandit,
  periksaPinPhpstan,
  type BanditSiap,
  type JalankanAnak,
  type PhpstanSiap
} from "./pasang-bandit-phpstan";

const sementara: string[] = [];
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "bp-uji-"));
  sementara.push(d);
  return d;
}
afterEach(() => {
  while (sementara.length > 0) rmSync(sementara.pop() as string, { recursive: true, force: true });
});

const pin = bacaPin();
const FPR = "CA7C2C7A30C8E8E1274A847651C67305FFC2E5C0";

describe("pin Bandit dan PHPStan", () => {
  test("pin nyata lolos pemeriksaan dan berkas pendukungnya cocok sha256 pin", () => {
    const b = pin.paketPython!.bandit!;
    const p = pin.phar!.phpstan!;
    expect(periksaPinBandit(b)).toEqual([]);
    expect(periksaPinPhpstan(p)).toEqual([]);
    const dir = join(PIN_BAWAAN, "..");
    expect(sha256Bytes(readFileSync(join(dir, b.requirements.berkas)))).toBe(b.requirements.sha256);
    expect(sha256Bytes(readFileSync(join(dir, p.kunci.berkas)))).toBe(p.kunci.sha256);
    expect(p.kunci.sidikJari).toBe(FPR);
  });
  test("requirements Bandit: semua paket ber-hash dan dipin ke versi persis (tanpa rentang)", () => {
    const b = pin.paketPython!.bandit!;
    const isi = readFileSync(join(PIN_BAWAAN, "..", b.requirements.berkas), "utf8");
    const baris = isi.split("\n").filter((x) => x && !x.startsWith("#") && !x.startsWith(" "));
    expect(baris.length).toBe(b.paket.length);
    for (const x of baris) expect(x).toMatch(/^[A-Za-z0-9_.-]+==[0-9][^\s]* \\$/);
    expect(isi).not.toMatch(/>=|<=|~=|\blatest\b/);
    expect(isi.match(/--hash=sha256:[0-9a-f]{64}/g)!.length).toBeGreaterThan(b.paket.length);
  });
  test("versi PHPStan dan Bandit dipin persis; url phar memuat versi", () => {
    expect(pin.phar!.phpstan!.asset.url).toContain(`/${pin.phar!.phpstan!.versi}/`);
    expect(pin.paketPython!.bandit!.versi).toMatch(/^\d+\.\d+\.\d+$/);
  });
  test("pin rusak ditolak", () => {
    const b = pin.paketPython!.bandit!;
    expect(periksaPinBandit({ ...b, status: "belum-terverifikasi" }).length).toBeGreaterThan(0);
    expect(periksaPinBandit({ ...b, requirements: { berkas: "../x", sha256: "abc" } }).length).toBeGreaterThan(0);
    expect(periksaPinBandit(undefined).length).toBeGreaterThan(0);
    const p = pin.phar!.phpstan!;
    expect(periksaPinPhpstan({ ...p, kunci: { ...p.kunci, sidikJari: "abc" } }).length).toBeGreaterThan(0);
    expect(periksaPinPhpstan({ ...p, asset: { url: "https://contoh.test/phpstan.phar", sha256: p.asset.sha256 } }).length).toBeGreaterThan(0);
    expect(periksaPinPhpstan(undefined).length).toBeGreaterThan(0);
  });
});

describe("nilaiStatusGpg: hanya VALIDSIG dengan sidik jari kunci utama persis", () => {
  const validsig = (utama = FPR): string => `[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 51C67305FFC2E5C0 PHPStan Bot\n[GNUPG:] VALIDSIG 143E36D5C2F10F65F29BD83374E8B72E3DD0895B 2026-11-15 1794772499 0 4 0 1 10 00 ${utama}\n`;
  test("lolos", () => expect(nilaiStatusGpg(validsig(), 0, FPR).ok).toBe(true));
  test("kunci utama berbeda ditolak walau subkunci valid", () => expect(nilaiStatusGpg(validsig("A".repeat(40)), 0, FPR).ok).toBe(false));
  test("BADSIG, ERRSIG, EXPKEYSIG, REVKEYSIG, NO_PUBKEY ditolak", () => {
    for (const s of ["BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "EXPSIG"]) {
      expect(nilaiStatusGpg(`[GNUPG:] ${s} 51C67305FFC2E5C0 x\n` + validsig(), 0, FPR).ok).toBe(false);
    }
  });
  test("tanpa VALIDSIG, VALIDSIG ganda, atau kode gpg bukan 0 ditolak", () => {
    expect(nilaiStatusGpg("[GNUPG:] GOODSIG X\n", 0, FPR).ok).toBe(false);
    expect(nilaiStatusGpg(validsig() + validsig(), 0, FPR).ok).toBe(false);
    expect(nilaiStatusGpg(validsig(), 1, FPR).ok).toBe(false);
  });
});

describe("argv Bandit dan PHPStan", () => {
  const b: BanditSiap = { versi: "1.9.4", python: { exe: "/usr/bin/python3", versi: "3.12" }, site: "/c/site", treeSha256: "t", requirementsSha256: "r" };
  test("Bandit: mode terisolasi -I, tanpa bytecode, site disisipkan, exit-zero, berkas eksplisit", () => {
    const a = argvBandit(b, ["a.py", "sub/b.py"]);
    expect(a.slice(0, 4)).toEqual(["/usr/bin/python3", "-I", "-B", "-c"]);
    expect(a[4]).toBe(KODE_JALAN_BANDIT);
    expect(a.slice(5)).toEqual(["/c/site", "-f", "json", "--exit-zero", "-q", "a.py", "sub/b.py"]);
    expect(KODE_JALAN_BANDIT).toContain("sys.path.insert(0,sys.argv[1])");
  });
  const s: PhpstanSiap = { versi: "2.3.6", phar: "/c/phpstan.phar", sha256: "x", php: "/usr/bin/php", verifikasi: { sidikJari: FPR, mode: "m" } };
  test("PHPStan tanpa konfigurasi repo: level bawaan template dan daftar berkas", () => {
    const r = argvPhpstan(s, "/repo", ["a.php"], () => false);
    expect(r.konfigurasi).toBeNull();
    expect(r.level).toBe(PHPSTAN_LEVEL_BAWAAN);
    expect(r.argv.slice(0, 3)).toEqual(["/usr/bin/php", "/c/phpstan.phar", "analyse"]);
    expect(r.argv).toContain("--error-format=json");
    expect(r.argv.slice(-3)).toEqual(["--level", String(PHPSTAN_LEVEL_BAWAAN), "a.php"]);
  });
  test("PHPStan dengan phpstan.neon repo: -c konfigurasi, level dan paths dari konfigurasi", () => {
    const r = argvPhpstan(s, "/repo", ["a.php"], (p) => p === "phpstan.neon.dist");
    expect(r.konfigurasi).toBe("phpstan.neon.dist");
    expect(r.level).toBeNull();
    expect(r.argv.slice(-2)).toEqual(["-c", "phpstan.neon.dist"]);
    expect(r.argv).not.toContain("a.php");
  });
});

describe("lingkungan pip dan Python", () => {
  test("PIP_* mesin tidak diteruskan; konfigurasi pip dimatikan", () => {
    const e = lingkunganPip({ PATH: "/bin", PIP_INDEX_URL: "https://evil", PIP_EXTRA_INDEX_URL: "x", HOME: "/h" }, "/tmp/h");
    expect(e.PIP_INDEX_URL).toBeUndefined();
    expect(e.PIP_EXTRA_INDEX_URL).toBeUndefined();
    expect(e.PIP_CONFIG_FILE).toBe("/dev/null");
    expect(e.HOME).toBe("/tmp/h");
  });
  const py = (versi: string): JalankanAnak => async () => ({ kode: 0, stdout: `${versi}\n`, stderr: "" });
  test("Python terlalu lama atau tidak ada ditolak", async () => {
    await expect(cariPython("3.10", py("3.9"), "/usr/bin/python3")).rejects.toThrow(/terlalu lama/);
    await expect(cariPython("3.10", py("3.12"), null)).rejects.toThrow(/tidak ada di PATH/);
    expect((await cariPython("3.10", py("3.12"), "/usr/bin/python3")).versi).toBe("3.12");
    expect((await cariPython("3.10", py("3.10"), "/usr/bin/python3")).versi).toBe("3.10");
  });
});

describe("pasangBandit: roda terverifikasi pip, pohon dipasang ulang setiap pasang", () => {
  const python = { exe: "/usr/bin/python3", versi: "3.12" };
  const RODA = "bandit-1.9.4-py3-none-any.whl";
  const ok = { kode: 0, stdout: "", stderr: "" };
  const TOLAK_HASH = "ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE.";
  /**
   * pip palsu. `download`: menaruh roda berisi "roda-asli" di --dest. `install`: hanya offline (--no-index) dari --find-links;
   * menolak roda yang hilang atau isinya bukan "roda-asli" (meniru cek `--require-hashes`, terbukti pada pip 24.0 sungguhan);
   * bila lolos membuat paket bandit di --target.
   */
  const pipPalsu = (panggilan: string[][], o: { gagalUnduh?: boolean; env?: Record<string, string>[] } = {}): JalankanAnak => async (argv, env) => {
    panggilan.push(argv);
    o.env?.push(env);
    if (argv[4] === "download") {
      if (o.gagalUnduh) return { kode: 1, stdout: "", stderr: TOLAK_HASH };
      const dest = argv[argv.indexOf("--dest") + 1] as string;
      mkdirSync(dest, { recursive: true });
      writeFileSync(join(dest, RODA), "roda-asli");
      return ok;
    }
    if (argv[4] !== "install" || !argv.includes("--no-index")) return { kode: 2, stdout: "", stderr: "pip palsu: hanya download atau install --no-index" };
    const w = join(argv[argv.indexOf("--find-links") + 1] as string, RODA);
    if (!existsSync(w)) return { kode: 1, stdout: "", stderr: "ERROR: No matching distribution found for bandit==1.9.4" };
    if (readFileSync(w, "utf8") !== "roda-asli") return { kode: 1, stdout: "", stderr: TOLAK_HASH };
    const target = argv[argv.indexOf("--target") + 1] as string;
    mkdirSync(join(target, "bandit"), { recursive: true });
    writeFileSync(join(target, "bandit", "__init__.py"), "# dari roda terverifikasi\n");
    return ok;
  };
  const sub = (panggilan: string[][]): string[] => panggilan.map((a) => a[4] as string);
  const dirBandit = (cache: string): string => join(cache, "bandit", `${pin.paketPython!.bandit!.versi}-py3.12`);
  const reqPath = join(PIN_BAWAAN, "..", pin.paketPython!.bandit!.requirements.berkas);

  test("argumen pip: unduh roda ber-hash; pasang offline dari roda (--no-index --find-links); tanpa PIP_* mesin", async () => {
    const cache = tmp();
    const panggilan: string[][] = [];
    const env: Record<string, string>[] = [];
    const r = await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan, { env }), env: { PATH: "/bin", PIP_INDEX_URL: "https://evil" } });
    expect(sub(panggilan)).toEqual(["download", "install"]);
    const [u, p] = panggilan as [string[], string[]];
    expect(u.slice(0, 5)).toEqual(["/usr/bin/python3", "-I", "-m", "pip", "download"]);
    for (const f of ["--require-hashes", "--no-deps", "--only-binary=:all:", "--no-cache-dir", "--dest"]) expect(u).toContain(f);
    expect(u[u.indexOf("-r") + 1]).toBe(reqPath);
    expect(p.slice(0, 5)).toEqual(["/usr/bin/python3", "-I", "-m", "pip", "install"]);
    for (const f of ["--no-index", "--find-links", "--require-hashes", "--no-deps", "--only-binary=:all:", "--no-cache-dir", "--no-compile", "--target"]) expect(p).toContain(f);
    expect(p[p.indexOf("--find-links") + 1]).toBe(join(dirBandit(cache), "roda"));
    expect(p[p.indexOf("-r") + 1]).toBe(reqPath);
    expect(env.length).toBe(2);
    for (const e of env) {
      expect(e.PIP_INDEX_URL).toBeUndefined();
      expect(e.PIP_CONFIG_FILE).toBe("/dev/null");
    }
    expect(readFileSync(join(r.site, "bandit", "__init__.py"), "utf8")).toBe("# dari roda terverifikasi\n");
    expect(r.treeSha256).toBe(digestPohon(r.site));
  });

  test("cache diracuni: pohon site dan catatan palsu yang saling cocok TIDAK dipakai; pasang memasang ulang dari roda", async () => {
    const cache = tmp();
    const panggilan: string[][] = [];
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    const dir = dirBandit(cache);
    // Pengisi cache menukar kode Bandit lalu menulis ulang catatan supaya digest pohonnya cocok.
    writeFileSync(join(dir, "site", "bandit", "__init__.py"), "import os  # racun\n");
    const catatan = JSON.parse(readFileSync(join(dir, "terpasang.json"), "utf8"));
    catatan.treeSha256 = digestPohon(join(dir, "site"));
    writeFileSync(join(dir, "terpasang.json"), JSON.stringify(catatan));
    const r = await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    expect(sub(panggilan)).toEqual(["download", "install", "install"]);
    expect(readFileSync(join(r.site, "bandit", "__init__.py"), "utf8")).toBe("# dari roda terverifikasi\n");
    expect((await cariBandit({ pin, cache, python })).treeSha256).toBe(digestPohon(r.site));
  });

  test("roda di cache ditolak pip (isi diganti atau hilang): diunduh ulang ke direktori baru lalu dipasang", async () => {
    const cache = tmp();
    const panggilan: string[][] = [];
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    const roda = join(dirBandit(cache), "roda", RODA);
    writeFileSync(roda, "roda-racun");
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    expect(sub(panggilan)).toEqual(["download", "install", "install", "download", "install"]);
    expect(readFileSync(roda, "utf8")).toBe("roda-asli");
    rmSync(roda);
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    expect(sub(panggilan).slice(5)).toEqual(["install", "download", "install"]);
  });

  test("pasang yang gagal di tengah membuat cariBandit menolak (catatan lama dihapus lebih dulu)", async () => {
    const cache = tmp();
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu([]) });
    writeFileSync(join(dirBandit(cache), "roda", RODA), "roda-racun");
    await expect(pasangBandit({ pin, cache, python, jalankan: pipPalsu([], { gagalUnduh: true }) })).rejects.toThrow(/pip download Bandit gagal.*HASHES/);
    await expect(cariBandit({ pin, cache, python })).rejects.toThrow(/belum terpasang/);
  });

  test("tanpa perubahan: pasang berikutnya tidak mengunduh; cariBandit menolak pohon yang diubah setelah pasang", async () => {
    const cache = tmp();
    const panggilan: string[][] = [];
    const r = await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    await pasangBandit({ pin, cache, python, jalankan: pipPalsu(panggilan) });
    expect(sub(panggilan)).toEqual(["download", "install", "install"]);
    expect((await cariBandit({ pin, cache, python })).treeSha256).toBe(r.treeSha256);
    writeFileSync(join(r.site, "bandit", "__init__.py"), "# disusupi\n");
    await expect(cariBandit({ pin, cache, python })).rejects.toThrow(/tidak cocok catatan/);
  });

  test("pip unduh menolak hash: Error; tidak ada roda, site, catatan, atau sisa staging", async () => {
    const cache = tmp();
    await expect(pasangBandit({ pin, cache, python, jalankan: pipPalsu([], { gagalUnduh: true }) })).rejects.toThrow(/pip download Bandit gagal.*HASHES/);
    const dir = dirBandit(cache);
    for (const n of ["roda", "roda.part", "site", "site.part", "terpasang.json"]) expect(existsSync(join(dir, n))).toBe(false);
  });

  test("requirements yang hash berkasnya tidak cocok pin: ditolak sebelum pip dipanggil", async () => {
    const d = tmp();
    const kopi = JSON.parse(readFileSync(PIN_BAWAAN, "utf8"));
    writeFileSync(join(d, "alat-l1.pin.json"), JSON.stringify(kopi));
    writeFileSync(join(d, kopi.paketPython.bandit.requirements.berkas), "bandit==1.9.4 \\\n    --hash=sha256:" + "0".repeat(64) + "\n");
    const panggilan: string[][] = [];
    await expect(pasangBandit({ pin: kopi, pinPath: join(d, "alat-l1.pin.json"), cache: tmp(), python, jalankan: pipPalsu(panggilan) })).rejects.toThrow(/requirements Bandit tidak cocok pin/);
    expect(panggilan.length).toBe(0);
  });
  test("cariBandit tanpa pemasangan: galat dengan petunjuk, tidak mengunduh", async () => {
    await expect(cariBandit({ pin, cache: tmp(), python })).rejects.toThrow(/belum terpasang.*pasang-bandit-phpstan\.ts pasang bandit/);
  });
});

describe("pasangPhpstan: tanda tangan GPG juga diverifikasi saat cache hit", () => {
  const pharIsi = new TextEncoder().encode("phar-uji");
  const ascIsi = new TextEncoder().encode("asc-uji");
  const VALIDSIG = `[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 51C67305FFC2E5C0 PHPStan Bot\n[GNUPG:] VALIDSIG 143E36D5C2F10F65F29BD83374E8B72E3DD0895B 2026-11-15 1794772499 0 4 0 1 10 00 ${FPR}\n`;
  const pinUji = (): BerkasPin => {
    const p = JSON.parse(JSON.stringify(pin)) as BerkasPin;
    const s = p.phar!.phpstan!;
    s.versi = "9.9.9";
    s.asset.sha256 = sha256Bytes(pharIsi);
    s.tandaTangan.sha256 = sha256Bytes(ascIsi);
    return p;
  };
  const siapkanCache = (cache: string, catatan?: object): string => {
    const dir = join(cache, "phpstan", "9.9.9");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "phpstan.phar"), pharIsi);
    if (catatan) writeFileSync(join(dir, "terpasang.json"), JSON.stringify(catatan));
    return dir;
  };
  const gpgPalsu = (panggilan: string[][], lolos = true): JalankanAnak => async (argv) => {
    panggilan.push(argv);
    if (argv.includes("--import")) return { kode: 0, stdout: "", stderr: "" };
    if (argv.includes("--verify")) return lolos ? { kode: 0, stdout: VALIDSIG, stderr: "" } : { kode: 1, stdout: "[GNUPG:] BADSIG 51C67305FFC2E5C0 PHPStan Bot\n", stderr: "" };
    throw new Error(`gpg palsu: argv tak dikenal ${argv.join(" ")}`);
  };
  const unduhPalsu = (url: string[], asc: Uint8Array = ascIsi) => async (u: string): Promise<Uint8Array> => {
    url.push(u);
    return u.endsWith(".asc") ? asc : pharIsi;
  };
  const dilarang = async (): Promise<never> => {
    throw new Error("tidak boleh dipanggil");
  };
  const MODE = "gpg-detached-offline";

  test("cache hit tanpa catatan: phar di cache diverifikasi GPG penuh (.asc diunduh dan dicek sha256-nya), lalu catatan ditulis", async () => {
    const cache = tmp();
    const dir = siapkanCache(cache);
    const p = pinUji();
    const url: string[] = [];
    const panggilan: string[][] = [];
    const s = await pasangPhpstan({ pin: p, cache, unduh: unduhPalsu(url), jalankan: gpgPalsu(panggilan), gpg: "/usr/bin/gpg" });
    expect(url).toEqual([p.phar!.phpstan!.tandaTangan.url]);
    const v = panggilan.find((a) => a.includes("--verify")) as string[];
    expect(v[v.length - 1]).toBe(join(dir, "phpstan.phar"));
    expect(s.verifikasi).toEqual({ sidikJari: FPR, mode: MODE });
    const c = JSON.parse(readFileSync(join(dir, "terpasang.json"), "utf8"));
    expect(c.pharSha256).toBe(p.phar!.phpstan!.asset.sha256);
    expect(c.sidikJari).toBe(FPR);
    expect(c.mode).toBe(MODE);
  });
  test("cache hit dengan catatan cocok: tanpa unduhan dan tanpa gpg", async () => {
    const cache = tmp();
    const p = pinUji();
    siapkanCache(cache, { pharSha256: p.phar!.phpstan!.asset.sha256, sidikJari: FPR, mode: MODE });
    const s = await pasangPhpstan({ pin: p, cache, unduh: dilarang, jalankan: dilarang, gpg: "/usr/bin/gpg" });
    expect(s.verifikasi).toEqual({ sidikJari: FPR, mode: MODE });
  });
  test("catatan bersidik jari lain, bermode lain, atau milik phar lain: diverifikasi ulang", async () => {
    const p = pinUji();
    const sha = p.phar!.phpstan!.asset.sha256;
    for (const c of [
      { pharSha256: sha, sidikJari: "A".repeat(40), mode: MODE },
      { pharSha256: sha, sidikJari: FPR, mode: "lain" },
      { pharSha256: "0".repeat(64), sidikJari: FPR, mode: MODE }
    ]) {
      const cache = tmp();
      siapkanCache(cache, c);
      const panggilan: string[][] = [];
      await pasangPhpstan({ pin: p, cache, unduh: unduhPalsu([]), jalankan: gpgPalsu(panggilan), gpg: "/usr/bin/gpg" });
      expect(panggilan.some((a) => a.includes("--verify"))).toBe(true);
    }
  });
  test("verifikasi GPG gagal saat cache hit: Error, phar di cache tidak dihapus, catatan tidak ditulis", async () => {
    const cache = tmp();
    const dir = siapkanCache(cache);
    await expect(pasangPhpstan({ pin: pinUji(), cache, unduh: unduhPalsu([]), jalankan: gpgPalsu([], false), gpg: "/usr/bin/gpg" })).rejects.toThrow(/GAGAL.*BADSIG/);
    expect(existsSync(join(dir, "phpstan.phar"))).toBe(true);
    expect(existsSync(join(dir, "terpasang.json"))).toBe(false);
  });
  test(".asc yang diunduh tidak cocok sha256 pin: ditolak sebelum gpg dijalankan", async () => {
    const cache = tmp();
    siapkanCache(cache);
    const panggilan: string[][] = [];
    await expect(pasangPhpstan({ pin: pinUji(), cache, unduh: unduhPalsu([], new TextEncoder().encode("asc-lain")), jalankan: gpgPalsu(panggilan), gpg: "/usr/bin/gpg" })).rejects.toThrow(/phpstan\.phar\.asc tidak cocok/);
    expect(panggilan.length).toBe(0);
  });
  test("gpg tidak ada di PATH saat cache hit tanpa catatan: gagal tertutup", async () => {
    const cache = tmp();
    siapkanCache(cache);
    await expect(pasangPhpstan({ pin: pinUji(), cache, unduh: dilarang, jalankan: dilarang, gpg: null })).rejects.toThrow(/gpg tidak ada di PATH/);
  });
});

describe("cariPhpstan", () => {
  test("belum terpasang atau hash cache rusak: galat; tanpa php: pesan jelas", async () => {
    const cache = tmp();
    await expect(cariPhpstan({ pin, cache })).rejects.toThrow(/belum terpasang/);
    const dir = join(cache, "phpstan", pin.phar!.phpstan!.versi);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "phpstan.phar"), "bukan phar");
    await expect(cariPhpstan({ pin, cache })).rejects.toThrow(/tidak cocok pin/);
  });
  test("phar sah di cache tetapi php tidak ada di PATH: gagal tertutup dengan pesan jelas", async () => {
    const cache = tmp();
    const dir = join(cache, "phpstan", "9.9.9");
    mkdirSync(dir, { recursive: true });
    const isi = new TextEncoder().encode("phar-palsu");
    writeFileSync(join(dir, "phpstan.phar"), isi);
    const p = JSON.parse(JSON.stringify(pin));
    p.phar.phpstan.versi = "9.9.9";
    p.phar.phpstan.asset.sha256 = sha256Bytes(isi);
    const lama = process.env.PATH;
    process.env.PATH = "/tidak-ada";
    try {
      await expect(cariPhpstan({ pin: p, cache })).rejects.toThrow(/php tidak ada di PATH/);
    } finally {
      process.env.PATH = lama;
    }
  });
});

describe("digestPohon", () => {
  test("stabil untuk isi sama, berubah bila satu byte atau satu nama berkas berubah", () => {
    const a = tmp();
    const b = tmp();
    for (const d of [a, b]) {
      mkdirSync(join(d, "x"), { recursive: true });
      writeFileSync(join(d, "x", "f"), "1");
      writeFileSync(join(d, "g"), "2");
    }
    expect(digestPohon(a)).toBe(digestPohon(b));
    writeFileSync(join(b, "g"), "3");
    expect(digestPohon(a)).not.toBe(digestPohon(b));
    writeFileSync(join(b, "g"), "2");
    writeFileSync(join(b, "tambahan"), "");
    expect(readdirSync(b).length).toBe(3);
    expect(digestPohon(a)).not.toBe(digestPohon(b));
  });
});
