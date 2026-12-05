import { deepStrictEqual } from 'node:assert/strict'
import { lstat, readFile, readdir } from 'node:fs/promises'
import { isAbsolute, join, resolve } from 'node:path'
import { validateAppUi } from '@rentnerproxy/app-contracts'
import app from '../../../app.config.json'

const root = resolve(import.meta.dir, '../../..')
const [directory] = Bun.argv.slice(2)
if (!directory || !isAbsolute(directory)) throw new Error('Expected an absolute package directory')

const files = [
    ['LICENSE', 0o644],
    ['app.json', 0o644],
    [app.api, 0o644],
    [app.entrypoint, 0o755],
    [app.ui.entrypoint, 0o644],
    ['ui/app.js', 0o644],
] as const
deepStrictEqual(
    (await readdir(directory, { recursive: true })).sort(),
    ['api', 'bin', 'ui', ...files.map(([path]) => path)].sort(),
)
for (const [path, mode] of files) {
    const file = await lstat(join(directory, path))
    if (!file.isFile() || file.size === 0 || (file.mode & 0o777) !== mode) {
        throw new Error('Invalid packaged file: ' + path)
    }
}

for (const path of [app.api, 'LICENSE']) {
    deepStrictEqual(await readFile(join(directory, path)), await readFile(join(root, path)))
}
const manifest = await Bun.file(join(directory, 'app.json')).json()
validateAppUi(manifest, await Bun.file(join(directory, app.api)).json())
deepStrictEqual(manifest, {
    ...app,
    target: process.env.APP_TARGET,
    source: {
        repositoryId: process.env.APP_SOURCE_REPOSITORY_ID,
        commit: process.env.APP_SOURCE_COMMIT,
    },
})
