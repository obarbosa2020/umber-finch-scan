// ============================================================================
//  UmberFinchScan - varredura forense de presenca e historico do modulo
//  "Umber Finch" (umber-finch.bin), embutido no Claude Desktop entre
//  15/12/2026 e 27/12/2026 e removido a partir da versao 20.3155.2.
//
//  Portatil: .NET Framework 4.0+ (presente em qualquer Windows 7 SP1+).
//  Compilar: compila.cmd   |   Rodar: escanear.cmd [opcoes]
//
//  A ferramenta e SOMENTE LEITURA. Nao apaga, nao altera, nao envia nada.
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace UmberFinchScan
{
    sealed class Finding
    {
        public int Severity;   // 0 info, 1 nota, 2 atencao, 3 alto, 4 critico
        public string Area;
        public string Title;
        public string Detail;
        public string Path;
        public string When;

        public Finding(int sev, string area, string title, string detail, string path, string when)
        {
            Severity = sev; Area = area; Title = title;
            Detail = detail; Path = path; When = when;
        }
    }

    sealed class Options
    {
        public List<string> Drives = new List<string>();
        public List<string> ExtraRoots = new List<string>();
        public string OutDir = null;
        public bool Deep = false;      // varredura de conteudo em toda a maquina
        public bool Quick = false;     // pula varredura de nomes no disco inteiro
        public bool NoHtml = false;
        public bool NoJson = false;
        public bool Open = false;
        public bool Quiet = false;
        public long MaxContentBytes = 400L * 1024 * 1024;
    }

    static class Program
    {
        const string TOOL = "UmberFinchScan";
        const string VERSION = "1.0.0";
        const string BUILD = "2026-12-29";

        // Versoes em que o modulo ja foi removido (Anthropic, 29/12/2026)
        static readonly string[] FIXED_STABLE = { "20.3155.2" };
        static readonly string[] FIXED_LATEST = { "20.9373.0" };
        static readonly string[] FIXED_STAGGERED = { "19.39161.8" };

        // Janela de operacao do modulo
        static readonly DateTime WINDOW_START = new DateTime(2026, 12, 15, 0, 0, 0);
        static readonly DateTime WINDOW_END = new DateTime(2026, 12, 28, 0, 0, 0);

        // Padroes fortes: se aparecerem, e o proprio modulo
        static readonly string[] PAT_STRONG = {
            "umber-finch", "umber_finch", "umberfinch", "umber finch",
            "4002574122"
        };
        // Padroes fracos: indicam a familia de codigo, mas podem existir sem o modulo.
        // device_check_token e residual conhecido: a build corrigida 20.3155.2 ainda
        // chama esse endpoint; nao e prova de presenca do modulo.
        static readonly string[] PAT_WEAK = {
            "device_check_token", "devicechecktoken", "deviceCheck", "device_check",
            "risk-control", "risk_control", "fraudpreventiontest"
        };

        static Options O = new Options();
        static List<Finding> F = new List<Finding>();
        static Dictionary<string, string> Facts = new Dictionary<string, string>();
        static List<string> Scanned = new List<string>();
        static List<string> Errors = new List<string>();
        static List<string> Notes = new List<string>();
        static List<string> MsixRoots = new List<string>();   // raizes reais dos pacotes MSIX
        static bool DesktopInstalled = false;
        static bool WindowActivity = false;
        static long FilesSeen = 0;
        static long DirsSeen = 0;
        static long BytesRead = 0;
        static DateTime StartedAt = DateTime.Now;
        static bool IsAdmin = false;
        static string Verdict = "";
        static int VerdictSev = 0;

        // ------------------------------------------------------------------ main
        [STAThread]
        static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }

            if (!ParseArgs(args)) return 2;

            Console.WriteLine();
            Console.WriteLine("  " + TOOL + " v" + VERSION + " (build " + BUILD + ")");
            Console.WriteLine("  Varredura de presenca/historico do modulo Umber Finch");
            Console.WriteLine("  ------------------------------------------------------------");

            CollectMachineFacts();

            Console.WriteLine("  [..] Pacotes Claude Desktop (MSIX/Store)");
            CheckAppxPackages();

            Console.WriteLine("  [..] Instalacoes classicas (instalador/Squirrel)");
            CheckClassicInstalls();

            Console.WriteLine("  [..] Pastas de dados e logs do Claude");
            CheckClaudeDataDirs();

            Console.WriteLine("  [..] Registro (instaladores, pacotes, atividade)");
            CheckRegistryArtifacts();

            Console.WriteLine("  [..] Provas de execucao (Prefetch, BAM, UserAssist, Amcache)");
            CheckExecutionEvidence();

            Console.WriteLine("  [..] Instaladores em Temp/Downloads/Lixeira");
            CheckLeftoverInstallers();

            Console.WriteLine("  [..] Claude Code (CLI) - fora do escopo do modulo, por registro");
            CheckClaudeCodeCli();

            Console.WriteLine("  [..] Varredura de nomes de arquivo no disco");
            ScanFileNames();

            Console.WriteLine("  [..] Varredura de conteudo nas pastas do Claude");
            ScanContents();

            if (O.Deep)
            {
                Console.WriteLine("  [..] Varredura de conteudo profunda (pode demorar)");
                ScanContentsDeep();
            }

            Console.WriteLine("  [..] Analisando e gerando relatorio");
            ComputeVerdict();

            string baseName = "umber-finch-" + SafeName(Environment.MachineName) + "-" +
                              StartedAt.ToString("yyyyMMdd-HHmmss");
            string outDir = ResolveOutDir();
            string html = null, json = null;

            try
            {
                Directory.CreateDirectory(outDir);
                if (!O.NoHtml) { html = Path.Combine(outDir, baseName + ".html"); File.WriteAllText(html, BuildHtml(), new UTF8Encoding(true)); }
                if (!O.NoJson) { json = Path.Combine(outDir, baseName + ".json"); File.WriteAllText(json, BuildJson(), new UTF8Encoding(true)); }
            }
            catch (Exception ex)
            {
                Error("gravacao do relatorio", ex.Message);
                Console.WriteLine("  [!!] Falha ao gravar relatorio: " + ex.Message);
            }

            PrintConsoleSummary(html, json);

            if (O.Open && html != null)
            {
                try { Process.Start(new ProcessStartInfo(html) { UseShellExecute = true }); } catch { }
            }

            // Codigo de saida: 0 limpo, 1 atencao, 2 achado, 3 inconclusivo
            return VerdictSev >= 3 ? 2 : (VerdictSev == 2 ? 1 : 0);
        }

        // ------------------------------------------------------------ argumentos
        static bool ParseArgs(string[] args)
        {
            O.Drives.Clear();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                switch (a)
                {
                    case "/?":
                    case "-h":
                    case "--help":
                    case "/help":
                        Help(); return false;
                    case "/profundo":
                    case "/deep":
                        O.Deep = true; break;
                    case "/rapido":
                    case "/quick":
                        O.Quick = true; break;
                    case "/nohtml":
                        O.NoHtml = true; break;
                    case "/nojson":
                        O.NoJson = true; break;
                    case "/abrir":
                    case "/open":
                        O.Open = true; break;
                    case "/quieto":
                    case "/quiet":
                        O.Quiet = true; break;
                    case "/out":
                    case "/saida":
                        if (i + 1 < args.Length) O.OutDir = args[++i];
                        break;
                    case "/drives":
                    case "/discos":
                        if (i + 1 < args.Length)
                        {
                            foreach (string d in args[++i].Split(new char[] { ',', ';' }))
                                if (d.Trim().Length > 0) O.Drives.Add(d.Trim());
                        }
                        break;
                    case "/path":
                    case "/pasta":
                        if (i + 1 < args.Length) O.ExtraRoots.Add(args[++i]);
                        break;
                    default:
                        if (a.StartsWith("/") || a.StartsWith("-"))
                        {
                            Console.WriteLine("  Opcao desconhecida: " + args[i]);
                            Help(); return false;
                        }
                        O.ExtraRoots.Add(args[i]);
                        break;
                }
            }
            return true;
        }

        static void Help()
        {
            Console.WriteLine();
            Console.WriteLine("  Uso: escanear.cmd [opcoes]");
            Console.WriteLine();
            Console.WriteLine("    /rapido            nao varre nomes de arquivo no disco inteiro");
            Console.WriteLine("    /profundo          varre conteudo em toda a maquina (lento)");
            Console.WriteLine("    /discos C,D        discos a varrer (padrao: discos fixos)");
            Console.WriteLine("    /pasta <dir>       pasta extra para varrer");
            Console.WriteLine("    /saida <dir>       onde gravar o relatorio");
            Console.WriteLine("    /abrir             abre o relatorio HTML ao terminar");
            Console.WriteLine("    /nohtml /nojson    nao gerar aquele formato");
            Console.WriteLine();
            Console.WriteLine("  Codigo de saida: 0 = limpo, 1 = atencao, 2 = achado.");
            Console.WriteLine();
        }

        // -------------------------------------------------------------- utilidades
        static void Add(int sev, string area, string title, string detail, string path, DateTime when)
        {
            Add(sev, area, title, detail, path, when == DateTime.MinValue ? "" : when.ToString("dd/MM/yyyy HH:mm"));
        }

        static void Add(int sev, string area, string title, string detail, string path, string when)
        {
            F.Add(new Finding(sev, area, title, detail, path, when));
            if (sev >= 2 && !O.Quiet)
            {
                string mark = sev >= 4 ? "[!!]" : (sev == 3 ? "[! ]" : "[ *]");
                Console.WriteLine("  " + mark + " " + title);
            }
        }

        static void Error(string where, string msg)
        {
            Errors.Add(where + ": " + msg);
        }

        static void Note(string msg)
        {
            Notes.Add(msg);
        }

        static string SafeName(string s)
        {
            if (s == null) return "pc";
            char[] bad = Path.GetInvalidFileNameChars();
            StringBuilder b = new StringBuilder();
            foreach (char c in s) b.Append(Array.IndexOf(bad, c) >= 0 ? '_' : c);
            return b.ToString();
        }

        static string ResolveOutDir()
        {
            if (!string.IsNullOrEmpty(O.OutDir)) return O.OutDir;
            try
            {
                string d = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (!string.IsNullOrEmpty(d) && Directory.Exists(d))
                {
                    Directory.CreateDirectory(Path.Combine(d, "umber-finch-relatorios"));
                    return Path.Combine(d, "umber-finch-relatorios");
                }
            }
            catch { }
            return Path.Combine(Path.GetTempPath(), "umber-finch-relatorios");
        }

        static bool IsSystemDir(string name)
        {
            switch (name.ToLowerInvariant())
            {
                case "system volume information":
                case "$recycle.bin":
                case "recovery":
                case "$winreagent":
                case "config.msi":
                case "perflogs":
                case "winsxs":
                case "driverstore":
                case "servicing":
                case "assembly":
                case "installer":
                case "softwaredistribution":
                case "prefetch":
                case "sru":
                    return true;
            }
            return false;
        }

        static List<string> _excludeDirs = null;

        static bool IsExcludedDir(string dir)
        {
            if (_excludeDirs == null)
            {
                _excludeDirs = new List<string>();
                try { AddRoot(_excludeDirs, Path.GetFullPath(ResolveOutDir())); } catch { }
                try
                {
                    string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (!string.IsNullOrEmpty(desk))
                        AddRoot(_excludeDirs, Path.GetFullPath(Path.Combine(desk, "umber-finch-relatorios")));
                }
                catch { }
                try { AddRoot(_excludeDirs, Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory)); } catch { }
                try { AddRoot(_excludeDirs, Path.GetFullPath(Path.Combine(Path.GetTempPath(), "umber-finch-relatorios"))); } catch { }
            }
            string d;
            try { d = Path.GetFullPath(dir).TrimEnd('\\'); } catch { return false; }
            foreach (string x in _excludeDirs)
            {
                string xx = x.TrimEnd('\\');
                if (string.Equals(d, xx, StringComparison.OrdinalIgnoreCase)) return true;
                if (d.StartsWith(xx + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        static IEnumerable<string> WalkFiles(string root)
        {
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                if (IsExcludedDir(dir)) continue;
                DirsSeen++;
                string[] subs;
                try { subs = Directory.GetDirectories(dir); }
                catch { subs = new string[0]; }

                string[] files;
                try { files = Directory.GetFiles(dir); }
                catch { files = new string[0]; }

                for (int i = 0; i < files.Length; i++)
                {
                    FilesSeen++;
                    yield return files[i];
                }

                for (int i = 0; i < subs.Length; i++)
                {
                    string s = subs[i];
                    try
                    {
                        FileAttributes at = File.GetAttributes(s);
                        if ((at & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }
                    if (IsSystemDir(Path.GetFileName(s))) continue;
                    stack.Push(s);
                }
            }
        }

        static string FmtSize(long b)
        {
            if (b >= 1024L * 1024 * 1024) return (b / 1024.0 / 1024 / 1024).ToString("N2") + " GB";
            if (b >= 1024L * 1024) return (b / 1024.0 / 1024).ToString("N2") + " MB";
            if (b >= 1024) return (b / 1024.0).ToString("N1") + " KB";
            return b + " B";
        }

        static DateTime SafeWrite(string p)
        {
            try { return File.GetLastWriteTime(p); } catch { return DateTime.MinValue; }
        }

        static DateTime DirWrite(string p)
        {
            try { return Directory.GetLastWriteTime(p); } catch { return DateTime.MinValue; }
        }

        static long SafeSize(string p)
        {
            try { return new FileInfo(p).Length; } catch { return 0; }
        }

        static RegistryKey RegKey(string hive, string path, bool writable)
        {
            try
            {
                RegistryKey root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
                return root.OpenSubKey(path, writable);
            }
            catch { return null; }
        }

        static string RegStr(RegistryKey k, string name)
        {
            if (k == null) return null;
            try
            {
                object o = k.GetValue(name);
                return o == null ? null : Convert.ToString(o);
            }
            catch { return null; }
        }

        static bool InWindow(DateTime d)
        {
            return d >= WINDOW_START && d <= WINDOW_END;
        }

        // Compara versoes "a.b.c.d" numericamente. >0 se a>b.
        static int CompareVer(string a, string b)
        {
            int[] va = VerParts(a), vb = VerParts(b);
            int n = Math.Max(va.Length, vb.Length);
            for (int i = 0; i < n; i++)
            {
                int x = i < va.Length ? va[i] : 0;
                int y = i < vb.Length ? vb[i] : 0;
                if (x != y) return x > y ? 1 : -1;
            }
            return 0;
        }

        static int[] VerParts(string v)
        {
            if (string.IsNullOrEmpty(v)) return new int[0];
            List<int> r = new List<int>();
            foreach (string p in v.Split('.'))
            {
                int n;
                if (int.TryParse(p, NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) r.Add(n);
                else break;
            }
            return r.ToArray();
        }

        // Retorna null se a versao ja e corrigida, senao descreve o risco.
        static string VersionRisk(string ver)
        {
            if (string.IsNullOrEmpty(ver)) return "versao desconhecida - nao e possivel afirmar que o modulo foi removido";
            if (CompareVer(ver, "20.3155.2") >= 0) return null;   // canal estavel/latest corrigidos
            if (VerParts(ver).Length > 0 && VerParts(ver)[0] <= 19 && CompareVer(ver, "19.39161.8") >= 0)
                return null;                                      // canal staggered corrigido
            return "versao anterior a correcao (20.3155.2 / 20.9373.0 / 19.39161.8) - pode conter o modulo";
        }

        // ------------------------------------------------------------ fatos maquina
        static void CollectMachineFacts()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal pr = new WindowsPrincipal(id);
                IsAdmin = pr.IsInRole(WindowsBuiltInRole.Administrator);
                Facts["usuario"] = id.Name;
            }
            catch { Facts["usuario"] = Environment.UserName; }

            Facts["maquina"] = Environment.MachineName;
            Facts["dominio"] = Environment.UserDomainName;
            Facts["so"] = OsName();
            Facts["so_64"] = Environment.Is64BitOperatingSystem ? "sim" : "nao";
            Facts["admin"] = IsAdmin ? "sim" : "nao";
            Facts["clr"] = Environment.Version.ToString();
            Facts["inicio"] = StartedAt.ToString("dd/MM/yyyy HH:mm:ss");
            Facts["fuso"] = TimeZoneInfo.Local.DisplayName;
            Facts["cultura"] = CultureInfo.CurrentCulture.Name;
            try { Facts["uptime_dias"] = ((TimeSpan)(DateTime.Now - DateTime.Now.AddMilliseconds(-Environment.TickCount))).TotalDays.ToString("N1"); }
            catch { }

            if (!IsAdmin)
                Note("Executado SEM privilegios de administrador: BAM, Amcache e parte do registro da maquina nao podem ser lidos. Para resultado completo, rode escanear-admin.cmd.");

            List<string> list = new List<string>();
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (d.DriveType != DriveType.Fixed) continue;
                    if (!d.IsReady) continue;
                    bool keep = O.Drives.Count == 0;
                    if (!keep)
                    {
                        foreach (string w in O.Drives)
                            if (w.TrimEnd('\\', ':').Equals(d.Name.TrimEnd('\\', ':'), StringComparison.OrdinalIgnoreCase)) keep = true;
                    }
                    if (keep) list.Add(d.RootDirectory.FullName);
                }
                catch { }
            }
            if (list.Count == 0) list.Add(Environment.GetFolderPath(Environment.SpecialFolder.System).Substring(0, 3));
            foreach (string p in list) Scanned.Add(p);
            foreach (string p in O.ExtraRoots) if (Directory.Exists(p)) Scanned.Add(p);

            Facts["discos"] = string.Join(", ", Scanned.ToArray());
        }

        // ---------------------------------------------------- 1) pacotes MSIX/Store
        static void CheckAppxPackages()
        {
            const string repo = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
            bool any = false;

            RegistryKey k = RegKey("HKCU", repo, false);
            if (k != null)
            {
                try
                {
                    foreach (string sub in k.GetSubKeyNames())
                    {
                        string low = sub.ToLowerInvariant();
                        if (low.IndexOf("claude") < 0) continue;
                        any = true;

                        RegistryKey pk = null;
                        try { pk = k.OpenSubKey(sub); } catch { }
                        string full = RegStr(pk, "PackageFullName");
                        if (string.IsNullOrEmpty(full)) full = sub;
                        string root = RegStr(pk, "PackageRootFolder");
                        if (string.IsNullOrEmpty(root)) root = Path.Combine(@"C:\Program Files\WindowsApps", sub);

                        string ver = VersionFromPackageFullName(full);
                        string risk = VersionRisk(ver);
                        DateTime when = DirWrite(root);
                        long size = DirSize(root);

                        AddRoot(MsixRoots, root);
                        DesktopInstalled = true;

                        // Verificacao direta do arquivo do modulo na raiz do pacote
                        CheckUmberFileIn(root);

                        Add(risk == null ? 1 : 3, "Claude Desktop",
                            "Pacote MSIX instalado: " + full,
                            "Versao " + (string.IsNullOrEmpty(ver) ? "?" : ver) + " - " + (risk == null ? "corrigida (sem o modulo)" : risk) +
                            (size > 0 ? " - " + FmtSize(size) : ""),
                            root, when);

                        if (pk != null) { try { pk.Close(); } catch { } }
                        Facts["claude_desktop_versao"] = ver;
                        Facts["claude_desktop_origem"] = "MSIX/Store";
                    }
                }
                catch (Exception ex) { Error("registro AppModel", ex.Message); }
                finally { try { k.Close(); } catch { } }
            }

            // Segundo local: pastas do usuario com o nome do pacote
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            try
            {
                if (Directory.Exists(Path.Combine(local, "Packages")))
                {
                    foreach (string d in Directory.GetDirectories(Path.Combine(local, "Packages")))
                    {
                        string n = Path.GetFileName(d).ToLowerInvariant();
                        if (n.IndexOf("claude") < 0) continue;
                        DateTime w = DirWrite(d);
                        Add(0, "Claude Desktop", "Pasta de dados do pacote: " + Path.GetFileName(d),
                            "Ultima escrita " + (w == DateTime.MinValue ? "?" : w.ToString("dd/MM/yyyy HH:mm")) +
                            (InWindow(w) ? " - DENTRO da janela 15-27/12/2026" : ""),
                            d, w);
                        if (InWindow(w))
                        {
                            WindowActivity = true;
                            Add(2, "Claude Desktop", "Atividade do Claude Desktop dentro da janela do modulo",
                                "A pasta do pacote foi escrita entre 15 e 27/12/2026, periodo em que o Umber Finch podia estar ativo.",
                                d, w);
                        }
                    }
                }
            }
            catch (Exception ex) { Error("pastas de pacote", ex.Message); }

            if (!any)
                Add(0, "Claude Desktop", "Nenhum pacote MSIX/Store do Claude registrado no perfil",
                    "O aplicativo da Microsoft Store (AnthropicPBC.Claude) nao esta instalado para este usuario.", "", DateTime.MinValue);
        }

        static string VersionFromPackageFullName(string full)
        {
            // AnthropicPBC.Claude_20.3155.2.0_x64__fnn82j28hfe8t
            try
            {
                string[] parts = full.Split('_');
                if (parts.Length >= 2) return parts[1];
            }
            catch { }
            return "";
        }

        static void AddRoot(List<string> list, string p)
        {
            foreach (string x in list) if (string.Equals(x, p, StringComparison.OrdinalIgnoreCase)) return;
            list.Add(p);
        }

        static string OsName()
        {
            try
            {
                RegistryKey k = RegKey("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false);
                if (k != null)
                {
                    string p = RegStr(k, "ProductName");
                    string d = RegStr(k, "DisplayVersion");
                    string b = RegStr(k, "CurrentBuild");
                    string u = RegStr(k, "UBR");
                    string ed = RegStr(k, "EditionID");
                    try { k.Close(); } catch { }
                    if (!string.IsNullOrEmpty(p))
                        return p + (string.IsNullOrEmpty(d) ? "" : " " + d) +
                               (string.IsNullOrEmpty(b) ? "" : " build " + b + (string.IsNullOrEmpty(u) ? "" : "." + u)) +
                               (string.IsNullOrEmpty(ed) ? "" : " (" + ed + ")");
                }
            }
            catch { }
            return Environment.OSVersion.VersionString;
        }

        // Procura o arquivo do modulo pelo nome dentro de uma raiz (pacote/instalacao).
        static void CheckUmberFileIn(string root)
        {
            if (!Directory.Exists(root)) return;
            try
            {
                foreach (string f in WalkFiles(root))
                {
                    string n = Path.GetFileName(f).ToLowerInvariant();
                    if (n.IndexOf("umber") < 0 || n.IndexOf("finch") < 0) continue;
                    Add(4, "ARTEFATO", "ARQUIVO DO MODULO DENTRO DA INSTALACAO: " + Path.GetFileName(f),
                        "O binario do modulo esta presente na pasta do aplicativo. Nao execute e preserve o arquivo. Tamanho " +
                        FmtSize(SafeSize(f)) + ".",
                        f, SafeWrite(f));
                }
            }
            catch (Exception ex) { Error("procura do modulo em " + root, ex.Message); }
        }

        static long DirSize(string path)
        {
            long total = 0;
            try
            {
                int n = 0;
                foreach (string f in WalkFiles(path))
                {
                    total += SafeSize(f);
                    if (++n > 200000) break;
                }
            }
            catch { }
            return total;
        }

        // ------------------------------------------------ 2) instalacoes classicas
        static void CheckClassicInstalls()
        {
            string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string ra = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

            List<string> candidates = new List<string>();
            candidates.Add(Path.Combine(la, "AnthropicClaude"));
            candidates.Add(Path.Combine(la, "Programs", "Claude"));
            candidates.Add(Path.Combine(la, "Programs", "claude"));
            candidates.Add(Path.Combine(la, "Programs", "AnthropicClaude"));
            candidates.Add(Path.Combine(la, "claude-updater"));
            candidates.Add(Path.Combine(la, "Claude"));
            candidates.Add(Path.Combine(ra, "Claude"));
            candidates.Add(Path.Combine(ra, "AnthropicClaude"));
            candidates.Add(Path.Combine(pf, "Claude"));
            candidates.Add(Path.Combine(pf, "AnthropicClaude"));
            candidates.Add(Path.Combine(pfx, "Claude"));
            candidates.Add(Path.Combine(pd, "Claude"));
            candidates.Add(Path.Combine(pd, "AnthropicClaude"));

            // descoberta: qualquer pasta de programas com nome claude
            try
            {
                string prog = Path.Combine(la, "Programs");
                if (Directory.Exists(prog))
                    foreach (string d in Directory.GetDirectories(prog))
                        if (Path.GetFileName(d).ToLowerInvariant().Contains("claude")) candidates.Add(d);
            }
            catch { }

            bool found = false;
            foreach (string c in candidates)
            {
                try
                {
                    if (!Directory.Exists(c)) continue;

                    if (!HasRealInstall(c))
                    {
                        Add(0, "Claude Desktop", "Pasta de dados do Claude (nao e instalacao): " + c,
                            "Contem logs e configuracao, sem executaveis do aplicativo. " + FmtSize(DirSize(c)) + ". Nao pode conter o modulo por si so.",
                            c, DirWrite(c));
                        continue;
                    }

                    found = true;
                    DesktopInstalled = true;
                    string ver = DetectVersionInDir(c);
                    string risk = VersionRisk(ver);
                    DateTime w = DirWrite(c);
                    CheckUmberFileIn(c);
                    Add(risk == null ? 1 : 3, "Claude Desktop",
                        "Instalacao classica encontrada: " + c,
                        "Versao detectada: " + (string.IsNullOrEmpty(ver) ? "nao identificada" : ver) +
                        " - " + (risk == null ? "corrigida" : risk) + " - " + FmtSize(DirSize(c)),
                        c, w);
                    if (!string.IsNullOrEmpty(ver) && Facts.ContainsKey("claude_desktop_versao") == false)
                    {
                        Facts["claude_desktop_versao"] = ver;
                        Facts["claude_desktop_origem"] = "instalador classico";
                    }
                }
                catch (Exception ex) { Error("instalacao classica " + c, ex.Message); }
            }

            if (!found)
                Add(0, "Claude Desktop", "Nenhuma instalacao classica (Electron/Squirrel) encontrada",
                    "Nao existem pastas de instalacao do Claude Desktop nos locais conhecidos.", "", DateTime.MinValue);
        }

        static bool HasRealInstall(string dir)
        {
            try
            {
                if (File.Exists(Path.Combine(dir, "package.json"))) return true;
                string asar = Path.Combine(dir, "resources", "app.asar");
                if (File.Exists(asar)) return true;
                if (Directory.GetFiles(dir, "*.exe", SearchOption.TopDirectoryOnly).Length > 0) return true;
                foreach (string s in Directory.GetDirectories(dir))
                {
                    string n = Path.GetFileName(s).ToLowerInvariant();
                    if (n.IndexOf("claude") >= 0 || n.StartsWith("app-"))
                        if (Directory.GetFiles(s, "*.exe", SearchOption.TopDirectoryOnly).Length > 0) return true;
                }
            }
            catch { }
            return false;
        }

        static string DetectVersionInDir(string dir)
        {
            // 1) package.json do app (Electron)
            try
            {
                string[] pj = Directory.GetFiles(dir, "package.json", SearchOption.AllDirectories);
                foreach (string p in pj)
                {
                    string t = ReadSmallText(p, 65536);
                    if (t == null) continue;
                    string v = JsonString(t, "version");
                    if (!string.IsNullOrEmpty(v) && v.Length < 24) return v;
                }
            }
            catch { }

            // 2) versao do executavel
            try
            {
                string[] exes = Directory.GetFiles(dir, "*.exe", SearchOption.TopDirectoryOnly);
                foreach (string e in exes)
                {
                    try
                    {
                        FileVersionInfo vi = FileVersionInfo.GetVersionInfo(e);
                        if (!string.IsNullOrEmpty(vi.FileVersion)) return vi.FileVersion;
                        if (!string.IsNullOrEmpty(vi.ProductVersion)) return vi.ProductVersion;
                    }
                    catch { }
                }
            }
            catch { }

            // 3) nome da pasta com padrao 20.3155.1
            try
            {
                foreach (string d in Directory.GetDirectories(dir))
                {
                    string n = Path.GetFileName(d);
                    if (n.Length > 3 && char.IsDigit(n[0]) && n.IndexOf('.') > 0) return n;
                }
            }
            catch { }

            return "";
        }

        static string ReadSmallText(string path, int max)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    int len = (int)Math.Min(max, fs.Length);
                    byte[] b = new byte[len];
                    int got = fs.Read(b, 0, len);
                    return Encoding.UTF8.GetString(b, 0, got);
                }
            }
            catch { return null; }
        }

        static string JsonString(string json, string key)
        {
            string needle = "\"" + key + "\"";
            int i = json.IndexOf(needle, StringComparison.Ordinal);
            if (i < 0) return null;
            int c = json.IndexOf(':', i + needle.Length);
            if (c < 0) return null;
            int q1 = json.IndexOf('"', c + 1);
            if (q1 < 0) return null;
            int q2 = json.IndexOf('"', q1 + 1);
            if (q2 < 0) return null;
            return json.Substring(q1 + 1, q2 - q1 - 1);
        }

        // ------------------------------------------------------- 3) pastas e logs
        static void CheckClaudeDataDirs()
        {
            List<string> roots = new List<string>();
            string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string ra = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            roots.Add(Path.Combine(la, "Claude"));
            roots.Add(Path.Combine(la, "AnthropicClaude"));
            roots.Add(Path.Combine(ra, "Claude"));
            roots.Add(Path.Combine(ra, "AnthropicClaude"));
            roots.Add(Path.Combine(ra, "claude-code"));

            bool any = false;
            foreach (string r in roots)
            {
                try
                {
                    if (!Directory.Exists(r)) continue;
                    any = true;
                    DateTime w = DirWrite(r);
                    List<string> logs = new List<string>();
                    List<string> inWindow = new List<string>();

                    int count = 0;
                    foreach (string f in WalkFiles(r))
                    {
                        count++;
                        if (count > 60000) break;
                        string name = Path.GetFileName(f);
                        if (name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) ||
                            name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ||
                            name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                            logs.Add(f);
                        DateTime fw = SafeWrite(f);
                        if (InWindow(fw) && inWindow.Count < 40) inWindow.Add(f + "  (" + fw.ToString("dd/MM HH:mm") + ")");
                    }

                    Add(0, "Claude Desktop", "Pasta de dados encontrada: " + r,
                        count + " arquivos - ultima escrita " + (w == DateTime.MinValue ? "?" : w.ToString("dd/MM/yyyy HH:mm")),
                        r, w);

                    if (inWindow.Count > 0)
                        Add(2, "Claude Desktop", "Arquivos do Claude escritos entre 15 e 27/12/2026 em " + r,
                            "Sinal de que o aplicativo esteve em uso durante a janela do modulo.",
                            r, "");

                    // conteudo dos logs
                    foreach (string lg in logs)
                    {
                        long sz = SafeSize(lg);
                        if (sz <= 0 || sz > 64L * 1024 * 1024) continue;
                        string[] hits = ScanFile(lg);
                        if (hits.Length == 0) continue;
                        bool strong = false;
                        foreach (string h in hits) if (IsStrong(h)) strong = true;
                        Add(strong ? 4 : 2, "Claude Desktop",
                            "Padrao do Umber Finch em log: " + Path.GetFileName(lg),
                            "Padroes encontrados: " + string.Join(", ", hits), lg, SafeWrite(lg));
                    }
                }
                catch (Exception ex) { Error("pasta de dados " + r, ex.Message); }
            }

            if (!any)
                Add(0, "Claude Desktop", "Nenhuma pasta de dados do Claude Desktop",
                    "Nao ha %LOCALAPPDATA%\\Claude, %APPDATA%\\Claude nem equivalentes.", "", DateTime.MinValue);
        }

        // ------------------------------------------------------------- 4) registro
        static void CheckRegistryArtifacts()
        {
            // 4.1 Desinstalacao
            string[] uninst = {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            foreach (string u in uninst)
            {
                RegistryKey k = RegKey("HKLM", u, false);
                ScanUninstall(k, "HKLM\\" + u);
                try { if (k != null) k.Close(); } catch { }
                k = RegKey("HKCU", u, false);
                ScanUninstall(k, "HKCU\\" + u);
                try { if (k != null) k.Close(); } catch { }
            }

            // 4.2 MUICache: prova de que instaladores foram executados
            RegistryKey mu = RegKey("HKCU",
                @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", false);
            if (mu != null)
            {
                try
                {
                    Dictionary<string, List<string>> byExe = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                    foreach (string name in mu.GetValueNames())
                    {
                        string low = name.ToLowerInvariant();
                        if (low.IndexOf("claude") < 0 && low.IndexOf("anthropic") < 0) continue;
                        // ignora binarios de trabalho do Claude Code (pasta Temp/scratchpad)
                        if (low.IndexOf("\\scratchpad\\") >= 0 || low.IndexOf("\\temp\\claude\\") >= 0 || low.IndexOf("\\.claude\\") >= 0) continue;

                        string exe = name;
                        string[] sufixos = { ".friendlyappname", ".applicationcompany", ".appiconreference" };
                        foreach (string sfx in sufixos)
                            if (exe.ToLowerInvariant().EndsWith(sfx))
                            { exe = exe.Substring(0, exe.Length - sfx.Length); break; }

                        List<string> vals;
                        if (!byExe.TryGetValue(exe, out vals)) { vals = new List<string>(); byExe[exe] = vals; }
                        string v = RegStr(mu, name);
                        if (!string.IsNullOrEmpty(v) && !vals.Contains(v)) vals.Add(v);
                    }

                    foreach (KeyValuePair<string, List<string>> kv in byExe)
                    {
                        string low = kv.Key.ToLowerInvariant();
                        bool installer = low.IndexOf("setup") >= 0 || low.IndexOf("installer") >= 0;
                        Add(installer ? 2 : 1, "Historico de execucao",
                            (installer ? "Instalador do Claude executado neste PC: " : "Executavel do Claude ja rodou: ") + Path.GetFileName(kv.Key),
                            "Caminho: " + kv.Key + (kv.Value.Count > 0 ? " | " + string.Join(" / ", kv.Value.ToArray()) : ""),
                            kv.Key, "");
                    }
                }
                catch (Exception ex) { Error("MUICache", ex.Message); }
                finally { try { mu.Close(); } catch { } }
            }

            // 4.3 Atividade em segundo plano / notificacoes / historico de app
            string[] activityRoots = {
                @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
                @"Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
                @"Software\Microsoft\Windows NT\CurrentVersion\HostActivityManager\CommitHistory",
                @"Software\Microsoft\Windows\CurrentVersion\Start\TileProperties"
            };
            foreach (string ar in activityRoots)
            {
                RegistryKey k = RegKey("HKCU", ar, false);
                if (k == null) continue;
                try
                {
                    foreach (string sub in k.GetSubKeyNames())
                    {
                        if (sub.ToLowerInvariant().IndexOf("claude") < 0) continue;
                        Add(1, "Historico de execucao", "Registro de atividade do app Claude: " + sub,
                            "Chave " + ar + " contem registro do aplicativo Claude que foi executado.",
                            "HKCU\\" + ar + "\\" + sub, "");
                    }
                }
                catch (Exception ex) { Error("atividade " + ar, ex.Message); }
                finally { try { k.Close(); } catch { } }
            }

            // 4.4 Associacao de protocolo claude://
            RegistryKey cls = RegKey("HKCU", @"Software\Classes\claude", false);
            if (cls != null)
            {
                string cmd = RegStr(RegKey("HKCU", @"Software\Classes\claude\shell\open\command", false), "");
                Add(0, "Claude Desktop", "Protocolo claude:// registrado",
                    "Algum cliente do Claude registrou o handler de link. Comando: " + (cmd == null ? "?" : cmd),
                    "HKCU\\Software\\Classes\\claude", "");
                try { cls.Close(); } catch { }
            }

            // 4.5 Extensao de navegador (native messaging) - apenas informativo
            RegistryKey nm = RegKey("HKCU", @"Software\Google\Chrome\NativeMessagingHosts", false);
            if (nm != null)
            {
                try
                {
                    foreach (string sub in nm.GetSubKeyNames())
                    {
                        if (sub.ToLowerInvariant().IndexOf("anthropic") < 0) continue;
                        Add(0, "Claude Code", "Integracao de navegador registrada: " + sub,
                            "Host de mensagens nativas do Claude Code no Chrome. Nao tem relacao com o Umber Finch.",
                            "HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\" + sub, "");
                    }
                }
                catch { }
                finally { try { nm.Close(); } catch { } }
            }
        }

        static void ScanUninstall(RegistryKey k, string path)
        {
            if (k == null) return;
            try
            {
                foreach (string sub in k.GetSubKeyNames())
                {
                    RegistryKey s = null;
                    try { s = k.OpenSubKey(sub); } catch { continue; }
                    if (s == null) continue;
                    string dn = RegStr(s, "DisplayName");
                    if (dn != null && dn.ToLowerInvariant().IndexOf("claude") >= 0)
                    {
                        string ver = RegStr(s, "DisplayVersion");
                        string loc = RegStr(s, "InstallLocation");
                        string risk = VersionRisk(ver);
                        Add(risk == null ? 1 : 3, "Claude Desktop",
                            "Programa instalado: " + dn + " " + ver,
                            (risk == null ? "Versao corrigida." : risk) + (string.IsNullOrEmpty(loc) ? "" : " | Pasta: " + loc),
                            path + "\\" + sub, "");
                    }
                    try { s.Close(); } catch { }
                }
            }
            catch (Exception ex) { Error("uninstall " + path, ex.Message); }
        }

        // --------------------------------------------------- 5) provas de execucao
        static void CheckExecutionEvidence()
        {
            // 5.1 Prefetch
            string pfDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            int pfTotal = 0, pfHit = 0;
            try
            {
                if (Directory.Exists(pfDir))
                {
                    string[] pfs = Directory.GetFiles(pfDir, "*.pf");
                    pfTotal = pfs.Length;
                    foreach (string p in pfs)
                    {
                        string n = Path.GetFileName(p).ToLowerInvariant();
                        if (n.IndexOf("claude") < 0 && n.IndexOf("anthropic") < 0 && n.IndexOf("umber") < 0) continue;
                        pfHit++;
                        DateTime w = SafeWrite(p);
                        Add(3, "Historico de execucao", "Prefetch: o Claude foi executado nesta maquina",
                            "Arquivo de prefetch encontrado. Ultima execucao/ajuste: " + w.ToString("dd/MM/yyyy HH:mm") +
                            (InWindow(w) ? " - DENTRO da janela do modulo" : ""),
                            p, w);
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                Note("Prefetch nao legivel sem privilegios de administrador (pasta protegida). Sem essa fonte, a prova de execucao depende de BAM/UserAssist/MUICache.");
            }
            catch (Exception ex) { Error("prefetch", ex.Message); }

            if (pfTotal == 0)
                Note("Prefetch desabilitado, vazio ou nao legivel (0 arquivos .pf acessados): nao ha como usar essa fonte como prova de execucao.");
            else if (pfHit == 0)
                Add(0, "Historico de execucao", "Prefetch ativo (" + pfTotal + " registros) e nenhum do Claude",
                    "Nenhum arquivo de prefetch do Claude encontrado - sinal de que o app nao foi executado recentemente.",
                    pfDir, DateTime.MinValue);

            // 5.2 BAM (Background Activity Moderator)
            bool bamRead = false;
            try
            {
                string sid = WindowsIdentity.GetCurrent().User.Value;
                string[] bamPaths = {
                    @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\" + sid,
                    @"SYSTEM\CurrentControlSet\Services\bam\UserSettings\" + sid
                };
                foreach (string bp in bamPaths)
                {
                    RegistryKey bk = RegKey("HKLM", bp, false);
                    if (bk == null) continue;
                    bamRead = true;
                    try
                    {
                        foreach (string name in bk.GetValueNames())
                        {
                            if (name.ToLowerInvariant().IndexOf("claude") < 0) continue;
                            byte[] data = bk.GetValue(name) as byte[];
                            DateTime w = DateTime.MinValue;
                            if (data != null && data.Length >= 8)
                            {
                                long ft = BitConverter.ToInt64(data, 0);
                                if (ft > 0) { try { w = DateTime.FromFileTime(ft); } catch { } }
                            }
                            Add(3, "Historico de execucao", "BAM: execucao registrada de " + Path.GetFileName(name),
                                "O Windows registrou execucao deste binario." +
                                (w != DateTime.MinValue ? " Ultima execucao: " + w.ToString("dd/MM/yyyy HH:mm") : "") +
                                (InWindow(w) ? " - DENTRO da janela do modulo" : ""),
                                name, w);
                        }
                    }
                    catch (Exception ex) { Error("bam", ex.Message); }
                    finally { try { bk.Close(); } catch { } }
                }
            }
            catch { }

            if (!bamRead)
                Note("BAM nao legivel (precisa de administrador). O BAM guarda apenas ~7 dias de historico.");

            // 5.3 UserAssist (ROT13)
            RegistryKey ua = RegKey("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist", false);
            int uaHits = 0, uaCode = 0;
            List<string> uaList = new List<string>();
            if (ua != null)
            {
                try
                {
                    foreach (string g in ua.GetSubKeyNames())
                    {
                        RegistryKey ck = null;
                        try { ck = ua.OpenSubKey(g + "\\Count"); } catch { }
                        if (ck == null) continue;
                        try
                        {
                            foreach (string name in ck.GetValueNames())
                            {
                                string dec = Rot13(name);
                                string dl = dec.ToLowerInvariant();
                                if (dl.IndexOf("claude") < 0) continue;

                                // binarios de trabalho do Claude Code (Temp/scratchpad) nao sao o app
                                if (dl.IndexOf("\\temp\\") >= 0 || dl.IndexOf("\\scratchpad\\") >= 0 || dl.IndexOf("\\.claude\\") >= 0)
                                {
                                    uaCode++;
                                    continue;
                                }

                                bool isDesktop = dl.IndexOf("claude.exe") >= 0
                                              || dl.IndexOf("\\anthropicclaude\\") >= 0
                                              || dl.IndexOf("\\programs\\claude\\") >= 0
                                              || dl.IndexOf("\\claude\\claude") >= 0
                                              || dl.IndexOf("claude_desktop") >= 0;
                                if (!isDesktop) { uaCode++; continue; }

                                uaHits++;
                                byte[] data = ck.GetValue(name) as byte[];
                                DateTime w = DateTime.MinValue;
                                if (data != null && data.Length >= 68)
                                {
                                    long ft = BitConverter.ToInt64(data, 60);
                                    if (ft > 0) { try { w = DateTime.FromFileTime(ft); } catch { } }
                                }
                                string item = dec + (w != DateTime.MinValue ? " (" + w.ToString("dd/MM/yyyy HH:mm") + ")" : "");
                                if (uaList.Count < 12) uaList.Add(item);
                            }
                        }
                        catch { }
                        finally { try { ck.Close(); } catch { } }
                    }
                }
                catch (Exception ex) { Error("userassist", ex.Message); }
                finally { try { ua.Close(); } catch { } }
            }

            if (uaHits > 0)
                Add(2, "Historico de execucao", "UserAssist: Claude Desktop ja foi iniciado pelo usuario (" + uaHits + " registro(s))",
                    string.Join(" | ", uaList.ToArray()), "", "");
            else
                Add(0, "Historico de execucao", "UserAssist sem registro do aplicativo Claude Desktop",
                    "Nenhum executavel do app desktop no historico de programas iniciados." +
                    (uaCode > 0 ? " (" + uaCode + " item(ns) referem-se a binarios do Claude Code em pastas temporarias e foram desconsiderados.)" : ""),
                    "", DateTime.MinValue);

            // 5.4 Amcache / SRUM (existe, mas nao e parseado aqui)
            string amcache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                                          @"AppCompat\Programs\Amcache.hve");
            if (File.Exists(amcache))
                Add(0, "Historico de execucao", "Amcache presente",
                    "C:\\Windows\\AppCompat\\Programs\\Amcache.hve existe (ultima escrita " +
                    SafeWrite(amcache).ToString("dd/MM/yyyy HH:mm") +
                    "). Contem historico de execucao de ate 30 dias, mas o arquivo e bloqueado pelo Windows e nao foi lido por esta ferramenta.",
                    amcache, SafeWrite(amcache));

            // 5.5 processos em execucao agora
            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    string n = "";
                    try { n = p.ProcessName; } catch { continue; }
                    if (n.ToLowerInvariant().IndexOf("claude") < 0) continue;
                    Add(1, "Agora", "Processo em execucao: " + n + " (PID " + p.Id + ")",
                        "O aplicativo esta rodando neste momento.", "", DateTime.Now);
                }
            }
            catch { }
        }

        static string Rot13(string s)
        {
            char[] a = s.ToCharArray();
            for (int i = 0; i < a.Length; i++)
            {
                char c = a[i];
                if (c >= 'a' && c <= 'z') a[i] = (char)('a' + (c - 'a' + 13) % 26);
                else if (c >= 'A' && c <= 'Z') a[i] = (char)('A' + (c - 'A' + 13) % 26);
            }
            return new string(a);
        }

        // --------------------------------------- 6) instaladores esquecidos/temp
        static void CheckLeftoverInstallers()
        {
            List<string> dirs = new List<string>();
            dirs.Add(Path.GetTempPath());
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + "\\Downloads");
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + "\\Temp");

            foreach (string d in dirs)
            {
                try
                {
                    if (!Directory.Exists(d)) continue;
                    foreach (string f in Directory.GetFiles(d, "*.exe", SearchOption.TopDirectoryOnly))
                    {
                        string n = Path.GetFileName(f).ToLowerInvariant();
                        if (n.IndexOf("claude") < 0 && n.IndexOf("anthropic") < 0) continue;
                        DateTime w = SafeWrite(f);
                        Add(2, "Instaladores", "Instalador do Claude encontrado: " + Path.GetFileName(f),
                            "Tamanho " + FmtSize(SafeSize(f)) + " | gravado em " + w.ToString("dd/MM/yyyy HH:mm") +
                            ". Instaladores podem conter a carga do aplicativo, inclusive modulos removidos depois.",
                            f, w);
                    }
                }
                catch (Exception ex) { Error("instaladores " + d, ex.Message); }
            }

            // Lixeira do usuario atual
            string rb = Path.Combine(Scanned.Count > 0 ? Scanned[0] : "C:\\", "$Recycle.Bin");
            try
            {
                if (Directory.Exists(rb))
                {
                    foreach (string d in Directory.GetDirectories(rb))
                    {
                        try
                        {
                            foreach (string f in Directory.GetFiles(d, "*", SearchOption.AllDirectories))
                            {
                                string n = Path.GetFileName(f).ToLowerInvariant();
                                if (n.IndexOf("claude") < 0 && n.IndexOf("umber") < 0) continue;
                                Add(2, "Lixeira", "Item do Claude na lixeira: " + Path.GetFileName(f),
                                    "Arquivo descartado mas ainda recuperavel (pode conter o modulo).",
                                    f, SafeWrite(f));
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // ------------------------------------------------------------ 7) Claude Code
        static void CheckClaudeCodeCli()
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string claudeDir = Path.Combine(home, ".claude");
            string claudeJson = Path.Combine(home, ".claude.json");

            bool present = false;
            if (Directory.Exists(claudeDir))
            {
                present = true;
                DateTime w = DirWrite(claudeDir);
                Add(0, "Claude Code", "Pasta do Claude Code presente: " + claudeDir,
                    "Dados de sessoes/CLI. Nao e local onde o Umber Finch se instala. Ultima escrita: " +
                    w.ToString("dd/MM/yyyy HH:mm") + " (" + FmtSize(DirSize(claudeDir)) + ")",
                    claudeDir, w);
            }
            if (File.Exists(claudeJson))
            {
                present = true;
                Add(0, "Claude Code", "Arquivo de configuracao do Claude Code: .claude.json",
                    "Contem device_id gerado localmente e historico de sessoes. Nao contem o modulo Umber Finch.",
                    claudeJson, SafeWrite(claudeJson));
            }

            // pacote npm global
            string npmPkg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                         @"npm\node_modules\@anthropic-ai\claude-code\package.json");
            if (File.Exists(npmPkg))
            {
                present = true;
                string txt = ReadSmallText(npmPkg, 32768);
                string ver = txt == null ? "" : JsonString(txt, "version");
                Add(0, "Claude Code", "Claude Code CLI (npm) instalado, versao " + ver,
                    "A Anthropic afirma que o teste Umber Finch nunca rodou no Claude Code de terminal, e a analise independente (LiteLoaderCC) nao encontrou o modulo nele.",
                    npmPkg, SafeWrite(npmPkg));
            }

            if (!present)
                Add(0, "Claude Code", "Claude Code nao encontrado neste perfil",
                    "Nao ha ~/.claude, ~/.claude.json nem pacote npm global.", "", DateTime.MinValue);
            else
                Add(0, "Claude Code", "Escopo do Umber Finch: somente Claude Desktop",
                    "Para o registro: o modulo foi distribuido no aplicativo Claude Desktop (MSIX/instalador). O Claude Code de terminal nao continha o arquivo umber-finch.bin, segundo a Anthropic e os pesquisadores que o analisaram.", "", DateTime.MinValue);
        }

        // ------------------------------------------------- 8) varredura de nomes
        static void ScanFileNames()
        {
            if (O.Quick)
            {
                Add(0, "Varredura", "Varredura de nomes no disco inteiro desativada (/rapido)",
                    "Somente locais conhecidos foram verificados.", "", DateTime.MinValue);
                return;
            }

            int hits = 0;
            Stopwatch sw = Stopwatch.StartNew();
            foreach (string root in Scanned)
            {
                if (!O.Quiet) Console.WriteLine("       varrendo nomes em " + root + " ...");
                foreach (string f in WalkFiles(root))
                {
                    string n = Path.GetFileName(f);
                    string low = n.ToLowerInvariant();
                    if (low.IndexOf("umber") < 0) continue;
                    if (low.IndexOf("finch") < 0) continue;
                    hits++;
                    DateTime w = SafeWrite(f);
                    Add(4, "ARTEFATO", "ARQUIVO DO MODULO ENCONTRADO: " + n,
                        "Um arquivo com o nome do modulo existe neste computador. Tamanho " + FmtSize(SafeSize(f)) +
                        ". Guarde o arquivo e nao execute.", f, w);
                }
            }
            if (hits == 0)
                Add(0, "Varredura", "Nenhum arquivo com nome umber/finch em " + Scanned.Count + " unidade(s)",
                    "Varredura de nomes concluida em " + sw.Elapsed.TotalSeconds.ToString("N0") + "s.", "", DateTime.MinValue);
        }

        // ---------------------------------------------- 9) varredura de conteudo
        static List<string> ClaudeContentRoots()
        {
            List<string> roots = new List<string>();
            string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string ra = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

            AddRoot(roots, Path.Combine(la, "Claude"));
            AddRoot(roots, Path.Combine(la, "AnthropicClaude"));
            AddRoot(roots, Path.Combine(la, "Programs", "Claude"));
            AddRoot(roots, Path.Combine(la, "Programs", "claude"));
            AddRoot(roots, Path.Combine(la, "Programs", "AnthropicClaude"));
            AddRoot(roots, Path.Combine(ra, "Claude"));
            AddRoot(roots, Path.Combine(ra, "AnthropicClaude"));
            AddRoot(roots, Path.Combine(pf, "Claude"));
            AddRoot(roots, Path.Combine(pf, "AnthropicClaude"));
            AddRoot(roots, Path.Combine(pfx, "Claude"));
            AddRoot(roots, Path.Combine(pd, "Claude"));
            try
            {
                string pk = Path.Combine(la, "Packages");
                if (Directory.Exists(pk))
                    foreach (string d in Directory.GetDirectories(pk))
                        if (Path.GetFileName(d).ToLowerInvariant().IndexOf("claude") >= 0) roots.Add(d);
            }
            catch { }

            // raizes dos pacotes MSIX obtidas do registro: a pasta
            // C:\Program Files\WindowsApps em si nao e listavel sem elevacao,
            // mas a pasta do pacote e acessivel.
            foreach (string m in MsixRoots) AddRoot(roots, m);

            List<string> ok = new List<string>();
            foreach (string r in roots)
            {
                try { if (Directory.Exists(r)) AddRoot(ok, r); }
                catch { }
            }
            return ok;
        }

        static void ScanContents()
        {
            List<string> roots = ClaudeContentRoots();
            if (roots.Count == 0)
            {
                Add(0, "Conteudo", "Nada para inspecionar: nenhuma pasta do Claude Desktop",
                    "Sem instalacao, o modulo nao pode estar presente.", "", DateTime.MinValue);
                return;
            }

            int files = 0, hits = 0;
            foreach (string r in roots)
            {
                if (!O.Quiet) Console.WriteLine("       conteudo em " + r + " ...");
                foreach (string f in WalkFiles(r))
                {
                    long sz = SafeSize(f);
                    if (!ShouldContentScan(f, sz)) continue;
                    files++;
                    string[] hs = ScanFile(f);
                    if (hs.Length == 0) continue;
                    hits++;
                    bool strong = false;
                    foreach (string h in hs) if (IsStrong(h)) strong = true;
                    bool residual = Array.IndexOf(hs, "device_check_token") >= 0 || Array.IndexOf(hs, "devicechecktoken") >= 0;
                    Add(strong ? 4 : 1, strong ? "ARTEFATO" : "Conteudo",
                        strong ? ("ASSINATURA DO MODULO EM ARQUIVO: " + Path.GetFileName(f))
                               : (residual ? ("Endpoint device_check_token presente (residual da versao corrigida): " + Path.GetFileName(f))
                                           : ("Indicador generico relacionado em arquivo: " + Path.GetFileName(f))),
                        "Padroes: " + string.Join(", ", hs) + " | Tamanho " + FmtSize(sz) +
                        (residual && !strong ? " | O endpoint device_check_token ainda e chamado pela build corrigida 20.3155.2; sozinho NAO indica o modulo Umber Finch." : ""),
                        f, SafeWrite(f));
                }
            }
            Add(0, "Conteudo", "Varredura de conteudo concluida: " + files + " arquivos em " + roots.Count + " pasta(s)",
                hits == 0 ? "Nenhuma assinatura do Umber Finch encontrada." : hits + " arquivo(s) com indicadores.",
                "", DateTime.MinValue);
        }

        static void ScanContentsDeep()
        {
            List<string> roots = new List<string>();
            string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string ra = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (Directory.Exists(la)) roots.Add(la);
            if (Directory.Exists(ra)) roots.Add(ra);
            if (Directory.Exists(pf)) roots.Add(pf);
            if (Directory.Exists(pfx)) roots.Add(pfx);

            int files = 0;
            foreach (string r in roots)
            {
                if (!O.Quiet) Console.WriteLine("       profundo em " + r + " ...");
                foreach (string f in WalkFiles(r))
                {
                    long sz = SafeSize(f);
                    if (!ShouldContentScan(f, sz)) continue;
                    files++;
                    if ((files % 25000) == 0) Console.WriteLine("          " + files + " arquivos...");
                    string[] hs = ScanFile(f);
                    if (hs.Length == 0) continue;
                    bool strong = false;
                    foreach (string h in hs) if (IsStrong(h)) strong = true;
                    Add(strong ? 4 : 1, strong ? "ARTEFATO" : "Conteudo",
                        (strong ? "ASSINATURA DO MODULO (profundo): " : "Indicador generico (profundo): ") + Path.GetFileName(f),
                        "Padroes: " + string.Join(", ", hs), f, SafeWrite(f));
                }
            }
            Add(0, "Conteudo", "Varredura profunda concluida: " + files + " arquivos", "", "", DateTime.MinValue);
        }

        static bool IsStrong(string hit)
        {
            string l = hit.ToLowerInvariant();
            return l.IndexOf("umber") >= 0 || l.IndexOf("4002574122") >= 0;
        }

        static readonly string[] SCAN_EXTS = {
            ".asar", ".js", ".mjs", ".cjs", ".json", ".bin", ".dll", ".exe", ".xml", ".pri",
            ".txt", ".log", ".ini", ".cfg", ".dat", ".node", ".wasm", ".map", ".yaml", ".yml",
            ".toml", ".pak", ".jsx", ".ts", ".nupkg", ".msi", ".ps1", ".bat", ".cmd", ".vbs"
        };

        static bool ShouldContentScan(string path, long size)
        {
            if (size <= 0 || size > O.MaxContentBytes) return false;
            if (size <= 2L * 1024 * 1024) return true;                 // arquivo pequeno: sempre
            string e = Path.GetExtension(path).ToLowerInvariant();
            return Array.IndexOf(SCAN_EXTS, e) >= 0;                    // grande: so extensoes relevantes
        }

        static byte[][] _needles = null;
        static string[] _patLabels = null;
        static int[][] _byFirst = null;

        static void InitPatterns()
        {
            if (_needles != null) return;
            List<string> pats = new List<string>();
            pats.AddRange(PAT_STRONG);
            pats.AddRange(PAT_WEAK);
            _needles = new byte[pats.Count][];
            _patLabels = pats.ToArray();
            for (int i = 0; i < pats.Count; i++) _needles[i] = Encoding.ASCII.GetBytes(pats[i].ToLowerInvariant());

            List<int>[] tmp = new List<int>[256];
            for (int i = 0; i < _needles.Length; i++)
            {
                byte b = _needles[i][0];
                if (tmp[b] == null) tmp[b] = new List<int>();
                tmp[b].Add(i);
            }
            _byFirst = new int[256][];
            for (int i = 0; i < 256; i++) _byFirst[i] = tmp[i] == null ? null : tmp[i].ToArray();
        }

        // Le o arquivo em blocos e devolve quais padroes apareceram.
        // Filtro pelo primeiro byte de cada padrao: torna a varredura praticamente linear.
        static string[] ScanFile(string path)
        {
            InitPatterns();
            bool[] found = new bool[_needles.Length];
            int remaining = _needles.Length;
            byte[] buf = new byte[1024 * 1024 + 128];

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096))
                {
                    int carry = 0;
                    while (true)
                    {
                        int got = fs.Read(buf, carry, buf.Length - carry);
                        if (got <= 0) break;
                        int total = carry + got;
                        BytesRead += got;

                        for (int i = 0; i < total; i++)
                        {
                            byte c0 = buf[i];
                            if (c0 >= (byte)'A' && c0 <= (byte)'Z') c0 = (byte)(c0 + 32);
                            int[] cand = _byFirst[c0];
                            if (cand == null) continue;
                            for (int k = 0; k < cand.Length; k++)
                            {
                                int p = cand[k];
                                if (found[p]) continue;
                                byte[] nd = _needles[p];
                                if (i + nd.Length > total) continue;   // sera retestado no proximo bloco
                                bool ok = true;
                                for (int j = 1; j < nd.Length; j++)
                                {
                                    byte b = buf[i + j];
                                    if (b >= (byte)'A' && b <= (byte)'Z') b = (byte)(b + 32);
                                    if (b != nd[j]) { ok = false; break; }
                                }
                                if (ok) { found[p] = true; remaining--; }
                            }
                            if (remaining == 0) break;
                        }
                        if (remaining == 0) break;

                        // preserva a cauda para padroes que cruzam blocos
                        int keep = 64;
                        if (total <= keep) carry = total;
                        else { Buffer.BlockCopy(buf, total - keep, buf, 0, keep); carry = keep; }
                    }
                }
            }
            catch { }

            List<string> hits = new List<string>();
            for (int i = 0; i < found.Length; i++) if (found[i]) hits.Add(_patLabels[i]);
            return hits.ToArray();
        }

        // ------------------------------------------------------------- veredito
        static void ComputeVerdict()
        {
            int maxSev = 0;
            foreach (Finding f in F) if (f.Severity > maxSev) maxSev = f.Severity;

            bool artifact = F.Any(x => x.Area == "ARTEFATO");
            bool vulnerable = F.Any(x => x.Area == "Claude Desktop" && x.Severity >= 3);
            bool windowActivity = WindowActivity ||
                F.Any(x => x.Title.IndexOf("dentro da janela", StringComparison.OrdinalIgnoreCase) >= 0);

            if (artifact)
            {
                Verdict = "ARTEFATO ENCONTRADO - o modulo Umber Finch (ou um arquivo/assinatura dele) esta neste computador";
                VerdictSev = 4;
            }
            else if (vulnerable)
            {
                Verdict = "EXPOSICAO POSSIVEL - Claude Desktop instalado em versao anterior a correcao";
                VerdictSev = 3;
            }
            else if (windowActivity)
            {
                Verdict = "ATENCAO - houve atividade do Claude Desktop durante a janela 15-27/12/2026";
                VerdictSev = 2;
            }
            else if (DesktopInstalled)
            {
                Verdict = "LIMPO - Claude Desktop presente, versao corrigida, sem artefatos do modulo";
                VerdictSev = 1;
            }
            else
            {
                Verdict = "SEM CLAUDE DESKTOP - o modulo nunca pode ter sido instalado por este caminho";
                VerdictSev = 0;
            }

            if (maxSev >= 4) VerdictSev = Math.Max(VerdictSev, 4);

            Facts["veredito"] = Verdict;
            Facts["veredito_nivel"] = VerdictSev.ToString();
            Facts["claude_desktop_instalado"] = DesktopInstalled ? "sim" : "nao";
            Facts["artefato_encontrado"] = artifact ? "sim" : "nao";
            Facts["atividade_na_janela_15-27dez"] = windowActivity ? "sim" : "nao";
            Facts["fim"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss");
            Facts["duracao_s"] = (DateTime.Now - StartedAt).TotalSeconds.ToString("N1");
            Facts["arquivos_vistos"] = FilesSeen.ToString("N0");
            Facts["pastas_vistas"] = DirsSeen.ToString("N0");
            Facts["bytes_lidos"] = FmtSize(BytesRead);
            Facts["erros"] = Errors.Count.ToString();
            if (!Facts.ContainsKey("claude_desktop_versao")) Facts["claude_desktop_versao"] = "nao instalado";
            if (!Facts.ContainsKey("claude_desktop_origem")) Facts["claude_desktop_origem"] = "-";
        }

        // ------------------------------------------------------- resumo console
        static void PrintConsoleSummary(string html, string json)
        {
            Console.WriteLine();
            Console.WriteLine("  ============================================================");
            Console.WriteLine("  VEREDITO: " + Verdict);
            Console.WriteLine("  ============================================================");
            Console.WriteLine();
            Console.WriteLine("  Maquina ......... " + Facts["maquina"] + "   usuario: " + Facts["usuario"]);
            Console.WriteLine("  SO .............. " + Facts["so"] + "   admin: " + Facts["admin"]);
            Console.WriteLine("  Claude Desktop .. " + Facts["claude_desktop_versao"] + " (" + Facts["claude_desktop_origem"] + ")");
            Console.WriteLine("  Discos .......... " + Facts["discos"]);
            Console.WriteLine("  Conferido ....... " + Facts["arquivos_vistos"] + " arquivos, " + Facts["pastas_vistas"] +
                              " pastas, " + Facts["bytes_lidos"] + " lidos em " + Facts["duracao_s"] + "s");
            Console.WriteLine();

            int n4 = 0, n3 = 0, n2 = 0, n1 = 0, n0 = 0;
            foreach (Finding f in F)
            {
                if (f.Severity >= 4) n4++;
                else if (f.Severity == 3) n3++;
                else if (f.Severity == 2) n2++;
                else if (f.Severity == 1) n1++;
                else n0++;
            }
            Console.WriteLine("  Achados: " + n4 + " critico(s), " + n3 + " alto(s), " + n2 +
                              " atencao, " + n1 + " nota(s), " + n0 + " informativo(s)");
            if (Errors.Count > 0) Console.WriteLine("  Falhas de leitura: " + Errors.Count + " (listadas no relatorio)");
            Console.WriteLine();

            if (n4 + n3 + n2 > 0)
            {
                Console.WriteLine("  --- itens que exigem atencao ---");
                foreach (Finding f in F)
                {
                    if (f.Severity < 2) continue;
                    Console.WriteLine("   [" + SevName(f.Severity) + "] " + f.Title);
                    if (!string.IsNullOrEmpty(f.Path)) Console.WriteLine("            " + f.Path);
                }
                Console.WriteLine();
            }

            if (html != null) Console.WriteLine("  Relatorio HTML: " + html);
            if (json != null) Console.WriteLine("  Relatorio JSON: " + json);
            Console.WriteLine();
        }

        static string SevName(int s)
        {
            switch (s)
            {
                case 4: return "CRITICO";
                case 3: return "ALTO";
                case 2: return "ATENCAO";
                case 1: return "NOTA";
                default: return "INFO";
            }
        }

        static string SevColor(int s)
        {
            switch (s)
            {
                case 4: return "#b3261e";
                case 3: return "#d93025";
                case 2: return "#e8710a";
                case 1: return "#1a73e8";
                default: return "#5f6368";
            }
        }

        // ---------------------------------------------------------- relatorio HTML
        static string BuildHtml()
        {
            StringBuilder h = new StringBuilder();
            h.Append("<!DOCTYPE html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">");
            h.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            h.Append("<title>Umber Finch - relatorio ").Append(E(Facts["maquina"])).Append("</title>");
            h.Append("<style>");
            h.Append("body{font-family:Segoe UI,Roboto,Arial,sans-serif;margin:0;background:#f6f7f9;color:#202124;line-height:1.5}");
            h.Append(".wrap{max-width:1080px;margin:0 auto;padding:28px 20px 60px}");
            h.Append("h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;border-bottom:2px solid #e0e3e7;padding-bottom:6px}");
            h.Append(".sub{color:#5f6368;font-size:13px;margin-bottom:22px}");
            h.Append(".verdict{border-left:8px solid #000;background:#fff;padding:18px 20px;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.12);margin-bottom:10px}");
            h.Append(".verdict .lbl{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#5f6368}");
            h.Append(".verdict .txt{font-size:19px;font-weight:600;margin-top:4px}");
            h.Append("table{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.10);border-radius:6px;overflow:hidden;font-size:14px}");
            h.Append("th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #eceff1;vertical-align:top}");
            h.Append("th{background:#f1f3f4;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#5f6368}");
            h.Append("td.k{width:210px;color:#5f6368;font-weight:600}");
            h.Append("tr:last-child td{border-bottom:none}");
            h.Append(".sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;letter-spacing:.05em}");
            h.Append(".card{background:#fff;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.10);padding:14px 16px;margin-bottom:10px;border-left:5px solid #dadce0}");
            h.Append(".card .t{font-weight:600}.card .d{margin-top:5px;font-size:13.5px;color:#3c4043}");
            h.Append(".card code{background:#f1f3f4;padding:1px 5px;border-radius:3px;font-size:12.5px;word-break:break-all}");
            h.Append(".meta{font-size:12px;color:#80868b;margin-top:6px}");
            h.Append("ul{margin:8px 0 0 18px;padding:0}li{margin:4px 0;font-size:13.5px}");
            h.Append(".box{background:#fff;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.10);padding:14px 16px;font-size:13.5px}");
            h.Append(".warn{background:#fff8e1;border-left:4px solid #f9a825}");
            h.Append("footer{margin-top:36px;font-size:12px;color:#80868b}");
            h.Append("@media print{body{background:#fff}.card,table,.box{box-shadow:none;border:1px solid #e0e0e0}}");
            h.Append("</style></head><body><div class=\"wrap\">");

            h.Append("<h1>Varredura Umber Finch</h1>");
            h.Append("<div class=\"sub\">Modulo de checagem de dispositivo embutido no Claude Desktop entre 15 e 27/12/2026 e removido a partir da versao 20.3155.2.</div>");

            h.Append("<div class=\"verdict\" style=\"border-left-color:").Append(VerdictSev >= 3 ? "#b3261e" : (VerdictSev == 2 ? "#e8710a" : (VerdictSev == 1 ? "#1a73e8" : "#188038"))).Append(";background:#fff\">");
            h.Append("<div class=\"lbl\">Veredito</div><div class=\"txt\">").Append(E(Verdict)).Append("</div></div>");

            h.Append("<h2>Resumo da maquina</h2><table>");
            Row(h, "Maquina", Facts["maquina"]);
            Row(h, "Usuario", Facts["usuario"]);
            Row(h, "Sistema", Facts["so"]);
            Row(h, "Administrador", Facts["admin"]);
            Row(h, "Claude Desktop", Facts["claude_desktop_versao"] + " (" + Facts["claude_desktop_origem"] + ")");
            Row(h, "Discos varridos", Facts["discos"]);
            Row(h, "Inicio / fim", Facts["inicio"] + "  -  " + Facts["fim"] + "  (" + Facts["duracao_s"] + "s)");
            Row(h, "Volume conferido", Facts["arquivos_vistos"] + " arquivos, " + Facts["pastas_vistas"] + " pastas, " + Facts["bytes_lidos"] + " lidos");
            h.Append("</table>");

            // achados por severidade
            h.Append("<h2>Achados</h2>");
            if (F.Count == 0) h.Append("<div class=\"box\">Nenhum achado registrado.</div>");
            else
            {
                int[] order = { 4, 3, 2, 1, 0 };
                foreach (int s in order)
                {
                    List<Finding> group = F.Where(x => x.Severity == s).ToList();
                    if (group.Count == 0) continue;
                    string label = s >= 4 ? "Critico" : (s == 3 ? "Alto" : (s == 2 ? "Atencao" : (s == 1 ? "Nota" : "Informativo")));
                    h.Append("<h2 style=\"font-size:15px;border:none;margin:22px 0 6px;color:").Append(SevColor(s)).Append("\">")
                     .Append(label).Append(" (").Append(group.Count).Append(")</h2>");
                    foreach (Finding f in group)
                    {
                        h.Append("<div class=\"card\" style=\"border-left-color:").Append(SevColor(s)).Append("\">");
                        h.Append("<div class=\"t\">").Append(E(f.Title)).Append("</div>");
                        if (!string.IsNullOrEmpty(f.Detail))
                            h.Append("<div class=\"d\">").Append(E(f.Detail)).Append("</div>");
                        if (!string.IsNullOrEmpty(f.Path))
                            h.Append("<div class=\"meta\"><code>").Append(E(f.Path)).Append("</code>")
                             .Append(string.IsNullOrEmpty(f.When) ? "" : " &nbsp;|&nbsp; " + E(f.When)).Append("</div>");
                        h.Append("</div>");
                    }
                }
            }

            if (Notes.Count > 0)
            {
                h.Append("<h2>Observacoes e limitacoes desta execucao</h2><div class=\"box warn\"><ul>");
                foreach (string n in Notes) h.Append("<li>").Append(E(n)).Append("</li>");
                h.Append("</ul></div>");
            }

            h.Append("<h2>O que esta ferramenta NAO prova</h2><div class=\"box\">");
            h.Append("<ul>");
            h.Append("<li><b>Ausencia de arquivo nao prova ausencia de execucao.</b> O modulo era criptografado, podia ser apagado por atualizacao do aplicativo e nao deixava copia permanente.</li>");
            h.Append("<li><b>O modulo nao gravava o conteudo do que era digitado.</b> Ele contava eventos de teclado e mouse por 5 segundos; nao ha evidencia de registro de teclas, leitura de conversas ou de arquivos.</li>");
            h.Append("<li><b>Nao foi possivel auditar o que a Anthropic recebeu.</b> Parte do relatorio enviado era criptografada para a empresa; a lista de 136 campos vem de um teste de laboratorio, nao de uma coleta real confirmada.</li>");
            h.Append("<li><b>Historico de execucao tem prazo.</b> Prefetch pode estar desabilitado, o BAM guarda cerca de 7 dias e o Amcache cerca de 30.</li>");
            h.Append("<li><b>Disco limpo ou formatado</b> apaga qualquer vestigio, e nenhuma varredura recupera isso.</li>");
            h.Append("<li><b>Varredura por nome</b> pode nao achar um arquivo renomeado; a varredura de conteudo cobre as pastas do Claude (ou tudo, com /profundo).</li>");
            h.Append("</ul></div>");

            if (Errors.Count > 0)
            {
                h.Append("<h2>Falhas de leitura (").Append(Errors.Count).Append(")</h2><div class=\"box\"><ul>");
                foreach (string e in Errors.Take(80)) h.Append("<li><code>").Append(E(e)).Append("</code></li>");
                if (Errors.Count > 80) h.Append("<li>... e mais ").Append(Errors.Count - 80).Append("</li>");
                h.Append("</ul></div>");
            }

            h.Append("<h2>Referencias</h2><div class=\"box\"><ul>");
            h.Append("<li>Anthropic Help Center - <i>Removing a fraud prevention test from Claude</i> (29/12/2026)</li>");
            h.Append("<li>LiteLoaderCC - <i>claude-risk-control-report</i> (analise independente do umber-finch.bin)</li>");
            h.Append("<li>The Crosscheck - checagem dos numeros divulgados (136 campos, teclas)</li>");
            h.Append("</ul></div>");

            h.Append("<footer>Gerado por ").Append(TOOL).Append(" v").Append(VERSION)
             .Append(" em ").Append(DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"))
             .Append(". Ferramenta somente leitura: nada foi alterado, apagado ou enviado.</footer>");
            h.Append("</div></body></html>");
            return h.ToString();
        }

        static void Row(StringBuilder h, string k, string v)
        {
            h.Append("<tr><td class=\"k\">").Append(E(k)).Append("</td><td>").Append(E(v)).Append("</td></tr>");
        }

        static string E(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
        }

        // ---------------------------------------------------------- relatorio JSON
        static string BuildJson()
        {
            StringBuilder j = new StringBuilder();
            j.Append("{\n");
            j.Append("  \"ferramenta\": \"").Append(TOOL).Append("\",\n");
            j.Append("  \"versao\": \"").Append(VERSION).Append("\",\n");
            j.Append("  \"gerado_em\": \"").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")).Append("\",\n");
            j.Append("  \"veredito\": \"").Append(J(Verdict)).Append("\",\n");
            j.Append("  \"veredito_nivel\": ").Append(VerdictSev).Append(",\n");

            j.Append("  \"maquina\": {\n");
            bool first = true;
            foreach (KeyValuePair<string, string> kv in Facts)
            {
                if (!first) j.Append(",\n");
                first = false;
                j.Append("    \"").Append(J(kv.Key)).Append("\": \"").Append(J(kv.Value)).Append("\"");
            }
            j.Append("\n  },\n");

            j.Append("  \"achados\": [\n");
            for (int i = 0; i < F.Count; i++)
            {
                Finding f = F[i];
                j.Append("    {\"severidade\": ").Append(f.Severity)
                 .Append(", \"nivel\": \"").Append(SevName(f.Severity))
                 .Append("\", \"area\": \"").Append(J(f.Area))
                 .Append("\", \"titulo\": \"").Append(J(f.Title))
                 .Append("\", \"detalhe\": \"").Append(J(f.Detail))
                 .Append("\", \"caminho\": \"").Append(J(f.Path))
                 .Append("\", \"quando\": \"").Append(J(f.When)).Append("\"}");
                if (i < F.Count - 1) j.Append(",");
                j.Append("\n");
            }
            j.Append("  ],\n");

            j.Append("  \"observacoes\": [");
            for (int i = 0; i < Notes.Count; i++)
            {
                if (i > 0) j.Append(", ");
                j.Append("\"").Append(J(Notes[i])).Append("\"");
            }
            j.Append("],\n");

            j.Append("  \"falhas_de_leitura\": [");
            for (int i = 0; i < Errors.Count; i++)
            {
                if (i > 0) j.Append(", ");
                j.Append("\"").Append(J(Errors[i])).Append("\"");
            }
            j.Append("]\n}\n");
            return j.ToString();
        }

        static string J(string s)
        {
            if (s == null) return "";
            StringBuilder b = new StringBuilder();
            foreach (char c in s)
            {
                switch (c)
                {
                    case '\\': b.Append("\\\\"); break;
                    case '"': b.Append("\\\""); break;
                    case '\n': b.Append("\\n"); break;
                    case '\r': b.Append("\\r"); break;
                    case '\t': b.Append("\\t"); break;
                    default:
                        if (c < 32) b.Append("\\u").Append(((int)c).ToString("x4"));
                        else b.Append(c);
                        break;
                }
            }
            return b.ToString();
        }
    }
}
