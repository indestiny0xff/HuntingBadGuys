/* Query-language fields of an analysed file, in one place.
   On the files view of Public and Internal a file is the document, so a field is written as
   is (file_type, go.module). On the scan pages a file is one item of the
   result's "efa" list, so the same field is written efa.file_type,
   efa.go.module. HBG_FILES.scan* are those prefixed copies. */
(function () {
  'use strict';
  var FIELDS = [
    // What the file is
    { f: 'name', d: 'File name', e: '"invoice.docm"' },
    { f: 'path', d: 'Path of the file on the site or in the import', e: '"/imported/a.exe"' },
    { f: 'file_type', d: 'Kind of file: pe, elf, binary, text, zip, pdf, jar, apk...', e: '"pe"' },
    { f: 'magic', d: 'Recognised format', e: '"ELF Binary"' },
    { f: 'size', d: 'Size in bytes (use > and < to compare)', e: '1000000' },
    { f: 'sha256', d: 'SHA-256 of the file', e: '"ace4aa9d..."' },
    { f: 'md5', d: 'MD5 of the file', e: '"140fa4fb..."' },
    { f: 'entropy', d: 'Entropy from 0 to 8 (above 7.2 is packed or encrypted)', e: '7.2' },
    { f: 'entropy_label', d: 'Entropy in words', e: '"high (compressed data)"' },
    { f: 'tags', d: 'Labels shown on the file: Go, .NET, Office, Macros, UPX unpacked...', e: '"Go"' },
    { f: 'language', d: 'Language of a text file', e: '"powershell"' },
    { f: 'script_kind', d: 'Script the deobfuscator handles: js, html, vbs...', e: '"js"' },
    { f: 'embedded_in', d: 'Document this file was extracted from', e: '"/pkg.rtf"' },
    { f: 'url', d: 'Address the file was downloaded from', e: '"https://evil.com/a.exe"' },
    // Detect-It-Easy
    { f: 'die.filetype', d: 'Detect-It-Easy: file type', e: '"PE64"' },
    { f: 'die.values.type', d: 'Detect-It-Easy: kind of detection (compiler, packer, protector...)', e: '"packer"' },
    { f: 'die.values.name', d: 'Detect-It-Easy: what was detected', e: '"UPX"' },
    { f: 'die.values.version', d: 'Detect-It-Easy: detected version', e: '"1.23.X"' },
    { f: 'die.values.string', d: 'Detect-It-Easy: full detection line', e: '"Compiler: Go(1.23.X)"' },
    // Executables
    { f: 'pe.arch', d: 'Windows program: architecture', e: '"x86-64"' },
    { f: 'pe.pe_type', d: 'Windows program: PE32 or PE32+', e: '"PE32+"' },
    { f: 'pe.is_dll', d: 'Windows program: is a DLL', e: 'true' },
    { f: 'pe.imported_dlls', d: 'Windows program: imported DLLs', e: '"wininet.dll"' },
    { f: 'pe.section_names.name', d: 'Windows program: section names', e: '"UPX0"' },
    { f: 'pe.timestamp', d: 'Windows program: build timestamp', e: '0' },
    { f: 'elf.machine', d: 'Linux program: architecture', e: '"x86-64"' },
    { f: 'elf.type', d: 'Linux program: executable or shared object', e: '"executable"' },
    { f: 'elf.shared_libs', d: 'Linux program: shared libraries', e: '"libc.so.6"' },
    // Packing
    { f: 'unpacked.packer', d: 'Packer removed before analysis', e: '"UPX"' },
    { f: 'unpacked.packed_sha256', d: 'SHA-256 of the packed original', e: '"ace4aa9d..."' },
    { f: 'packed.packer', d: 'Packer that could not be removed', e: '"UPX"' },
    // Installers and archives
    { f: 'is_installer', d: 'Installer or archive, and its kind: nsis, inno, msi, sfx, cab, 7z, zip, tar...', e: '"nsis"' },
    { f: 'installer.tool', d: 'Package: tool that unpacked it', e: '"7-Zip"' },
    { f: 'installer.total_files', d: 'Package: number of files inside', e: '10' },
    { f: 'installer.files.name', d: 'Package: names of the files inside', e: '"setup.exe"' },
    { f: 'installer.files.sha256', d: 'Package: hashes of the files inside', e: '"958c526d..."' },
    { f: 'installer.files.size', d: 'Package: sizes of the files inside', e: '1000000' },
    // Go
    { f: 'is_go', d: 'Go program', e: 'true' },
    { f: 'go.module', d: 'Go: module path of the program', e: '"example.test/stealer"' },
    { f: 'go.go_version', d: 'Go: compiler version', e: '"1.23.12"' },
    { f: 'go.os', d: 'Go: target system', e: '"windows"' },
    { f: 'go.arch', d: 'Go: target architecture', e: '"amd64"' },
    { f: 'go.dependencies', d: 'Go: third-party modules', e: '"github.com/"' },
    { f: 'go.packages.name', d: 'Go: packages of the program', e: '"main"' },
    { f: 'go.names_look_obfuscated', d: 'Go: names look obfuscated (garble)', e: 'true' },
    // .NET
    { f: 'is_dotnet', d: '.NET program', e: 'true' },
    { f: 'dotnet.assembly', d: '.NET: assembly name', e: '"Client"' },
    { f: 'dotnet.obfuscator', d: '.NET: detected obfuscator', e: '".NET Reactor"' },
    { f: 'dotnet.target_framework', d: '.NET: target framework', e: '".NETFramework,Version=v4.8"' },
    { f: 'dotnet.references', d: '.NET: referenced assemblies', e: '"System.Net.Http"' },
    { f: 'dotnet.classes.path', d: '.NET: decompiled files', e: '"Stealer/Program.cs"' },
    // Python
    { f: 'is_pyinstaller', d: 'PyInstaller program', e: 'true' },
    { f: 'is_pyc', d: 'Python bytecode file', e: 'true' },
    { f: 'python.python_version', d: 'Python: version of the bytecode', e: '"3.11"' },
    { f: 'python.entry_points', d: 'Python: scripts the program starts with', e: '"main"' },
    { f: 'python.modules.path', d: 'Python: decompiled modules', e: '"stealer.pyc"' },
    // Java and Android
    { f: 'jadx.classes.path', d: 'Java: decompiled classes', e: '"com/evil/Main.java"' },
    { f: 'apk.jadx.classes.path', d: 'Android: decompiled classes', e: '"com/evil/MainActivity.java"' },
    { f: 'apk.so_files.path', d: 'Android: native libraries', e: '"lib/arm64-v8a/libnative.so"' },
    // Documents
    { f: 'is_office', d: 'Office or RTF document, and its kind', e: '"rtf"' },
    { f: 'office.container', d: 'Document: container format', e: '"OpenXML"' },
    { f: 'office.macros.name', d: 'Document: macro modules', e: '"ThisDocument"' },
    { f: 'office.auto_exec.keyword', d: 'Document: macro that runs by itself', e: '"AutoOpen"' },
    { f: 'office.suspicious.keyword', d: 'Document: suspicious macro keyword', e: '"Shell"' },
    { f: 'office.iocs.keyword', d: 'Document: address or file name found in a macro', e: '"http://"' },
    { f: 'office.external_links.target', d: 'Document: remote template or linked object', e: '"http://"' },
    { f: 'office.external_links.type', d: 'Document: kind of external link', e: '"attachedTemplate"' },
    { f: 'office.objects.kind', d: 'Document: embedded object kind', e: '"OLE package"' },
    { f: 'office.objects.class', d: 'Document: embedded object class', e: '"Equation.3"' },
    { f: 'office.objects.sha256', d: 'Document: embedded object hash', e: '"9b5cbf8e..."' },
    { f: 'office.dde', d: 'Document: DDE commands', e: '"cmd"' },
    { f: 'office.vba_stomping', d: 'Document: macro source and compiled code differ', e: 'true' },
    // Scripts
    { f: 'jsdeobf.changed', d: 'Script: the deobfuscator changed it', e: 'true' },
    { f: 'jsdeobf.steps.name', d: 'Script: deobfuscation steps tried', e: '"webcrack"' },
    { f: 'jsdeobf.new_indicators.urls', d: 'Script: addresses that appeared after cleaning', e: '"http://"' },
    { f: 'jsdeobf.new_indicators.hosts', d: 'Script: hosts that appeared after cleaning', e: '"gate.example.test"' },
    { f: 'jsdeobf.new_indicators.ips', d: 'Script: IPs that appeared after cleaning', e: '"203.0.113.7"' },
    { f: 'artifacts.dropped_files', d: 'Script: file names it writes', e: '"note.bat"' },
    // Assistant
    { f: 'ai_source.agent', d: 'An agent rebuilt source code for this file', e: '"binary-reverser"' },
  ];
  // Only on the files views: where the file comes from.
  var ORIGIN = [
    { f: 'source', d: 'Where the file comes from: "scan" (found on a site) or "import"', e: '"import"' },
    { f: 'target', d: 'Scanned site, or name of the import', e: '"evil.com"' },
    { f: 'domain', d: 'Domain the file belongs to', e: '"evil.com"' },
    { f: 'scanned_at', d: 'When it was scanned or imported', e: '"2026-12"' },
    { f: 'case_name', d: 'Case it is filed in', e: '"Campaign"' },
    { f: 'folder_name', d: 'Folder of that case', e: '"Stealers"' },
  ];
  // Only on the Internal page.
  var INTERNAL = [
    { f: 'visibility', d: 'Who sees the file: "private" (you and your teams) or "public"', e: '"private"' },
  ];
  var HELP = [
    { cat: 'Files: type and identity', items: [
      { q: 'file_type == "pe"', d: 'Windows programs' },
      { q: 'file_type in ["pe","elf","binary"]', d: 'Any executable' },
      { q: 'sha256 == "<hash>"', d: 'One file by its hash' },
      { q: 'name endswith ".docm"', d: 'By file name' },
      { q: 'size > 1000000', d: 'Larger than 1 MB' },
      { q: 'entropy >= 7.2', d: 'Packed or encrypted content' },
      { q: 'tags == "Go"', d: 'By a label shown on the file' },
    ] },
    { cat: 'Files: packers and compilers', items: [
      { q: 'die.values.type == "packer"', d: 'Detect-It-Easy found a packer' },
      { q: 'die.values.name contains "UPX"', d: 'Detected by name' },
      { q: 'unpacked.packer == "UPX"', d: 'Unpacked before analysis' },
      { q: 'packed exists', d: 'Still packed' },
      { q: 'pe.imported_dlls contains "wininet"', d: 'Imports a DLL' },
      { q: 'pe.section_names.name startswith "UPX"', d: 'By section name' },
    ] },
    { cat: 'Files: installers and archives', items: [
      { q: 'is_installer exists', d: 'Installers and archives' },
      { q: 'is_installer in ["nsis","inno","msi"]', d: 'Windows installers' },
      { q: 'installer.files.name endswith ".exe"', d: 'Packages that carry a program' },
      { q: 'installer.files.sha256 == "<hash>"', d: 'Packages that carry one given file' },
      { q: 'installer.total_files > 100', d: 'Large packages' },
      { q: 'embedded_in endswith ".msi"', d: 'Files extracted from an MSI' },
    ] },
    { cat: 'Files: Go, .NET, Python, Java', items: [
      { q: 'is_go == true', d: 'Go programs' },
      { q: 'go.module contains "stealer"', d: 'Go module path' },
      { q: 'go.dependencies contains "telegram"', d: 'Go third-party module' },
      { q: 'go.names_look_obfuscated == true', d: 'Obfuscated Go names' },
      { q: 'dotnet.obfuscator exists', d: 'Obfuscated .NET' },
      { q: 'dotnet.references contains "System.Net"', d: '.NET reference' },
      { q: 'is_pyinstaller == true', d: 'PyInstaller programs' },
      { q: 'python.modules.path contains "steal"', d: 'Python module name' },
      { q: 'jadx.classes.path contains "Main"', d: 'Java class name' },
    ] },
    { cat: 'Files: documents and scripts', items: [
      { q: 'office.macros exists', d: 'Documents with macros' },
      { q: 'office.auto_exec.keyword == "AutoOpen"', d: 'Macro that runs on opening' },
      { q: 'office.suspicious.keyword == "Shell"', d: 'Macro that starts a program' },
      { q: 'office.external_links.type == "attachedTemplate"', d: 'Remote template' },
      { q: 'office.objects.class contains "Equation"', d: 'Equation Editor object' },
      { q: 'jsdeobf.changed == true', d: 'Scripts that were obfuscated' },
      { q: 'jsdeobf.new_indicators.urls exists', d: 'Hidden addresses revealed' },
      { q: 'ai_source exists', d: 'Source rebuilt by an agent' },
    ] },
  ];
  var ORIGIN_HELP = { cat: 'Files: where they come from', items: [
    { q: 'source == "import"', d: 'Imported by a person' },
    { q: 'source == "scan"', d: 'Found on a scanned site' },
    { q: 'domain == "evil.com"', d: 'Files of one domain' },
    { q: 'case_name contains "campaign"', d: 'Files of a case' },
    { q: 'scanned_at startswith "2026-12"', d: 'By month' },
  ] };
  function prefixed(text) {
    // file_type == "pe"  ->  efa.file_type == "pe" (every field of the query)
    var names = FIELDS.map(function (x) { return x.f; }).sort(function (a, b) { return b.length - a.length; });
    var roots = {};
    names.forEach(function (n) { roots[n.split('.')[0]] = true; });
    return text.replace(/(^|[\s(])([a-z_][\w.]*)(?=\s+(==|!=|~=|>=|<=|>|<|contains|startswith|endswith|in|exists|not)\b|\s*(==|!=|~=|>=|<=|>|<))/g,
      function (m, lead, field) { return roots[field.split('.')[0]] ? lead + 'efa.' + field : m; });
  }
  // "name" and "tags" are worked out for the files views only.
  function scanField(x) { return x.f !== 'name' && x.f !== 'tags'; }
  window.HBG_FILES = {
    fields: ORIGIN.concat(FIELDS),
    internalFields: INTERNAL,
    help: [ORIGIN_HELP].concat(HELP),
    scanFields: FIELDS.filter(scanField).map(function (x) {
      return { f: 'efa.' + x.f, d: 'File: ' + x.d, e: x.e };
    }),
    scanHelp: HELP.map(function (c) {
      return { cat: c.cat, icon: '', items: c.items.filter(function (i) { return !/^(name|tags) /.test(i.q); }).map(function (i) { return { q: prefixed(i.q), d: i.d }; }) };
    }),
  };
})();
