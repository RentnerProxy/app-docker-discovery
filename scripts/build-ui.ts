import { chmod, copyFile, mkdir } from 'node:fs/promises'
import { join, resolve } from 'node:path'

const source = resolve(import.meta.dir, '../web/src/features/DockerDiscovery')

export async function buildUi(directory: string) {
    await mkdir(directory)
    const result = await Bun.build({
        entrypoints: [join(source, 'app.tsx')],
        outdir: directory,
        format: 'iife',
        target: 'browser',
        env: 'disable',
        define: { 'process.env.NODE_ENV': JSON.stringify('production') },
        minify: true,
    })
    if (!result.success) throw new AggregateError(result.logs, 'Docker Discovery UI build failed')
    const entrypoint = join(directory, 'index.html')
    await copyFile(join(source, 'index.html'), entrypoint)
    await chmod(entrypoint, 0o644)
    await chmod(join(directory, 'app.js'), 0o644)
}
