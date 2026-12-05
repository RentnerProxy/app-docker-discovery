import { chmod, copyFile, lstat, mkdir, readFile, readdir } from 'node:fs/promises'
import { isAbsolute, join, resolve } from 'node:path'
import { validateAppUi } from '@rentnerproxy/app-contracts'
import app from '../app.config.json'
import { buildUi } from './build-ui'

const root = resolve(import.meta.dir, '..')
const core = join(root, 'core')

function nativeTarget() {
    if (process.platform === 'linux') {
        if (process.arch === 'x64') return 'linux-amd64'
        if (process.arch === 'arm64') return 'linux-arm64'
    }
    throw new Error('Package compilation requires native AMD64 or ARM64 Linux')
}

type CargoMessage = {
    reason?: string
    target?: { name?: string; kind?: string[] }
    executable?: string | null
    message?: { rendered?: string | null }
}

async function buildBackend() {
    const cargo = Bun.spawn(['cargo', 'build', '--locked', '--release', '--message-format=json'], {
        cwd: core,
        stderr: 'inherit',
        stdout: 'pipe',
    })
    const [output, code] = await Promise.all([new Response(cargo.stdout).text(), cargo.exited])
    const messages = output
        .split('\n')
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as CargoMessage)
    for (const { message } of messages) {
        if (message?.rendered) process.stderr.write(message.rendered)
    }
    if (code !== 0) throw new Error('Docker Discovery backend compilation failed')
    const artifact = messages.find(
        ({ reason, target }) =>
            reason === 'compiler-artifact' &&
            target?.name === 'app' &&
            target.kind?.includes('bin'),
    )
    if (!artifact?.executable) throw new Error('Cargo did not report the Docker Discovery binary')
    return artifact.executable
}

const {
    APP_PACKAGE_DIR: directory,
    APP_TARGET: target,
    APP_SOURCE_REPOSITORY_ID: repositoryId,
    APP_SOURCE_COMMIT: commit,
} = process.env

if (
    !directory ||
    !isAbsolute(directory) ||
    target !== nativeTarget() ||
    !repositoryId ||
    !/^[1-9][0-9]{0,19}$/u.test(repositoryId) ||
    !commit ||
    !/^[a-f0-9]{40}$/u.test(commit)
) {
    throw new Error('Expected an absolute APP_PACKAGE_DIR, native APP_TARGET and source ID/commit')
}

const openApi = await readFile(join(root, app.api))
const manifest = validateAppUi(
    { ...app, target, source: { repositoryId, commit } },
    JSON.parse(openApi.toString('utf8')),
)
await mkdir(directory, { recursive: true })
if (!(await lstat(directory)).isDirectory() || (await readdir(directory)).length !== 0) {
    throw new Error('Package output must be an empty directory')
}

const backend = await buildBackend()
await mkdir(join(directory, 'bin'))
await copyFile(backend, join(directory, manifest.entrypoint))
await chmod(join(directory, manifest.entrypoint), 0o755)
await mkdir(join(directory, 'api'))
await Bun.write(join(directory, manifest.api), openApi)
await buildUi(join(directory, 'ui'))
const license = join(directory, 'LICENSE')
await copyFile(join(root, 'LICENSE'), license)
await chmod(license, 0o644)
await Bun.write(join(directory, 'app.json'), JSON.stringify(manifest) + '\n')
