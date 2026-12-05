import { mountAppUi } from '@rentnerproxy/app-ui/react'
import { act, type ReactNode } from 'react'

/*
 * The UI bridge fixture from the Rust app template. It mirrors the remote element tree
 * and sends operation responses and events through the real bridge.
 */

type Message = Record<string, unknown>
type WireNode =
    | {
          id: string
          type: 1
          element: string
          properties: Record<string, unknown>
          attributes?: { slot: string }
          eventListeners?: Record<string, true>
          children: WireNode[]
      }
    | { id: string; type: 3 | 8; data: string }

export interface RemoteNode {
    readonly id: string
    readonly element: string | undefined
    text: string | undefined
    properties: Record<string, unknown>
    slot: string | undefined
    readonly listeners: Set<string>
    readonly children: RemoteNode[]
}

export interface Problem {
    readonly status: number
    readonly code: string
    readonly title?: string
}

export type Answer = (
    operationId: string,
    payload: Record<string, unknown>,
) => Record<string, unknown> | Problem | Promise<Record<string, unknown> | Problem>

const binding = { installId: 'docker-discovery', installationGeneration: 1, generation: 1 }
// The property, attribute and listener updates of Remote DOM's records.
const attributeUpdate = 2
const listenerUpdate = 3

function isProblem(value: Record<string, unknown> | Problem): value is Problem {
    return typeof value.status === 'number' && typeof value.code === 'string'
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0))

/** Lets messages, microtask batches and React renders run; a few turns cover a round trip. */
export async function settle(turns = 6) {
    await act(async () => {
        for (let turn = 0; turn < turns; turn += 1) {
            // oxlint-disable-next-line no-await-in-loop -- Each turn lets the next message run.
            await tick()
        }
    })
}

export async function openAppUi({
    app,
    answer,
    permissionKeys = ['inventory-view'],
    locale = 'en-GB',
    withContext = true,
}: {
    app: ReactNode
    answer: Answer
    permissionKeys?: string[]
    locale?: string
    /** False keeps the context back, as before the platform sends it after the bootstrap. */
    withContext?: boolean
}) {
    const root: RemoteNode = {
        id: '~',
        element: undefined,
        text: undefined,
        properties: {},
        slot: undefined,
        listeners: new Set(),
        children: [],
    }
    const nodes = new Map<string, RemoteNode>([['~', root]])
    const calls: { operationId: string; payload: Record<string, unknown> }[] = []
    const session = new MessageChannel()
    const ready: { port?: MessagePort } = {}
    let context = { theme: 'light', locale, route: 'overview', ready: true, permissionKeys }

    function build(wire: WireNode): RemoteNode {
        const node: RemoteNode =
            wire.type === 1
                ? {
                      id: wire.id,
                      element: wire.element,
                      text: undefined,
                      properties: { ...wire.properties },
                      slot: wire.attributes?.slot,
                      listeners: new Set(Object.keys(wire.eventListeners ?? {})),
                      children: wire.children.map(build),
                  }
                : {
                      id: wire.id,
                      element: undefined,
                      text: wire.type === 3 ? wire.data : undefined,
                      properties: {},
                      slot: undefined,
                      listeners: new Set(),
                      children: [],
                  }
        nodes.set(node.id, node)
        return node
    }

    function forget(node: RemoteNode) {
        nodes.delete(node.id)
        for (const child of node.children) forget(child)
    }

    function apply(record: unknown[]) {
        const [kind, id] = record as [number, string]
        const node = nodes.get(id)
        if (!node) throw new Error(`Unknown remote node ${id}`)
        if (kind === 0) node.children.splice(record[3] as number, 0, build(record[2] as WireNode))
        else if (kind === 1) {
            const [removed] = node.children.splice(record[2] as number, 1)
            if (removed) forget(removed)
        } else if (kind === 2) node.text = record[2] as string
        else {
            const [, , name, value, update] = record as [number, string, string, unknown, number]
            if (update === listenerUpdate) {
                if (value) node.listeners.add(name)
                else node.listeners.delete(name)
            } else if (update === attributeUpdate) {
                node.slot = typeof value === 'string' ? value : undefined
            } else if (value === undefined) {
                delete node.properties[name]
            } else {
                node.properties[name] = value
            }
        }
    }

    function send(message: Message) {
        session.port1.postMessage({ ...message, ...binding })
    }

    session.port1.addEventListener('message', ({ data }: MessageEvent<Message>) => {
        if (data.type === 'remote:mutate') {
            for (const record of data.records as unknown[][]) apply(record)
        } else if (data.type === 'apiRequest') {
            const operationId = String(data.operationId)
            const payload = data.payload as Record<string, unknown>
            calls.push({ operationId, payload })
            void Promise.resolve(answer(operationId, payload)).then((result) => {
                send({
                    type: 'apiResult',
                    requestId: data.requestId,
                    result: isProblem(result)
                        ? {
                              ok: false,
                              problem: {
                                  requestId: String(data.requestId),
                                  status: result.status,
                                  code: result.code,
                                  title: result.title ?? 'Refused',
                                  type: `urn:rentnerproxy:problem:${result.code}`,
                              },
                          }
                        : { ok: true, payload: result },
                })
            })
        }
    })
    session.port1.start()

    const mounted = await act(async () =>
        mountAppUi(app, {
            nonce: 'frame-nonce',
            host: {
                postMessage(_message: unknown, _origin: string, ports?: Transferable[]) {
                    // happy-dom's MessagePort is another class than Bun's, so check the shape.
                    const [port] = ports ?? []
                    if (port && 'postMessage' in port) ready.port = port
                },
            },
        }),
    )
    await settle()
    ready.port?.postMessage({ type: 'runtime:bootstrap', bridgeVersion: '1.0.0', ...binding }, [
        session.port2,
    ])
    await settle()
    if (withContext) send({ type: 'context', ...context })
    await settle(12)

    function all(element: string, from: RemoteNode = root): RemoteNode[] {
        return [
            ...(from.element === element ? [from] : []),
            ...from.children.flatMap((child) => all(element, child)),
        ]
    }

    return {
        root,
        calls,
        all,
        /** The first element of this kind whose properties match, or an error naming it. */
        find(element: string, match: Record<string, unknown> = {}, from: RemoteNode = root) {
            const found = all(element, from).find((node) =>
                Object.entries(match).every(([name, value]) => node.properties[name] === value),
            )
            if (!found) throw new Error(`No ${element} matching ${JSON.stringify(match)}`)
            return found
        },
        /** The plain text below a node, as the platform would show it. */
        text(node: RemoteNode = root): string {
            return [node.text ?? '', ...node.children.map((child) => this.text(child))].join('')
        },
        async emit(node: RemoteNode, event: string, detail: unknown = {}) {
            if (!node.listeners.has(event))
                throw new Error(`${node.element} does not listen to ${event}`)
            send({ type: 'remote:event', node: node.id, event, detail })
            await settle(12)
        },
        async updateContext(next: Partial<typeof context>) {
            context = { ...context, ...next }
            send({ type: 'context', ...context })
            await settle(12)
        },
        async close() {
            await act(async () => mounted.unmount())
            session.port1.close()
        },
    }
}
