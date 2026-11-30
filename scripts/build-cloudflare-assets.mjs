import { copyFile, mkdir, cp } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(root, 'public');
const pages = ['index.html', 'portfolio.html', 'admin.html', 'exit.html', 'social.json'];

await mkdir(output, { recursive: true });
for (const file of pages) await copyFile(path.join(root, file), path.join(output, file));

try {
  await cp(path.join(root, 'content', 'media'), path.join(output, 'media'), { recursive: true });
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
