// 把项目打包成单个 Windows exe，并写入图标和版本信息。
// 用法：npm install && npm run build
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { exec } from '@yao-pkg/pkg';
import * as ResEdit from 'resedit';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkgJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const outDir = path.join(root, 'dist');
const outFile = path.join(outDir, 'CockpitLoader.exe');

fs.mkdirSync(outDir, { recursive: true });
await exec({
  input: root,
  targets: ['node22-win-x64'],
  output: outFile,
  compress: 'GZip',
});

// @yao-pkg/pkg 不支持写 exe 图标，用 resedit 替换图标和版本资源
const exe = ResEdit.NtExecutable.from(fs.readFileSync(outFile), { ignoreCert: true });
const res = ResEdit.NtExecutableResource.from(exe);

const iconFile = ResEdit.Data.IconFile.from(fs.readFileSync(path.join(root, 'assets', 'icon.ico')));
const groups = ResEdit.Resource.IconGroupEntry.fromEntries(res.entries);
const groupId = groups.length ? groups[0].id : 1;
const lang = groups.length ? groups[0].lang : 1033;
ResEdit.Resource.IconGroupEntry.replaceIconsForResource(
  res.entries,
  groupId,
  lang,
  iconFile.icons.map((item) => item.data),
);

const viList = ResEdit.Resource.VersionInfo.fromEntries(res.entries);
const vi = viList.length ? viList[0] : ResEdit.Resource.VersionInfo.createEmpty();
const [major, minor, patch] = String(pkgJson.version || '1.0.0').split('.').map((n) => Number(n) || 0);
vi.setFileVersion(major, minor, patch, 0, 1033);
vi.setProductVersion(major, minor, patch, 0, 1033);
vi.setStringValues(
  { lang: 1033, codepage: 1200 },
  {
    ProductName: 'Cockpit Loader',
    FileDescription: 'Cockpit Tools 上号器（非官方）',
    CompanyName: 'aliang-labs',
    LegalCopyright: 'Copyright (c) 2026 aliang-labs. MIT License.',
    OriginalFilename: 'CockpitLoader.exe',
    InternalName: 'CockpitLoader',
    FileVersion: pkgJson.version || '1.0.0',
    ProductVersion: pkgJson.version || '1.0.0',
  },
);
vi.outputToResourceEntries(res.entries);

res.outputResource(exe);
fs.writeFileSync(outFile, Buffer.from(exe.generate()));

const sizeMb = (fs.statSync(outFile).size / 1024 / 1024).toFixed(1);
console.log(`已生成 ${path.relative(root, outFile)}（${sizeMb} MB）`);
