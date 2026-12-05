import { GlobalRegistrator } from '@happy-dom/global-registrator'

let registered = false

/**
 * The DOM the remote UI tests run in. Call before `@rentnerproxy/app-ui` loads: Remote DOM's
 * elements extend HTMLElement, and its mutation observer extends MutationObserver.
 *
 * happy-dom leaves `previousSibling` empty on the records of inserted nodes, which browsers set.
 * Remote DOM derives the insert position from it, so every insert would land at index 0. The
 * observer here fills in the sibling the node has when the records are delivered, as Remote DOM
 * reads positions from the current tree anyway.
 */
export function registerRemoteDom(url = 'https://platform.test/__app-ui/frame/index.html') {
    if (GlobalRegistrator.isRegistered) return
    GlobalRegistrator.register({ url })
    registered = true
    Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
    const Native = globalThis.MutationObserver
    globalThis.MutationObserver = class extends Native {
        constructor(callback: MutationCallback) {
            super((records, observer) =>
                callback(
                    records.map((record) => {
                        const [first] = record.addedNodes
                        if (record.type !== 'childList' || !first || record.previousSibling)
                            return record
                        return {
                            type: record.type,
                            target: record.target,
                            addedNodes: record.addedNodes,
                            removedNodes: record.removedNodes,
                            previousSibling: first.previousSibling,
                            nextSibling: record.nextSibling,
                            attributeName: record.attributeName,
                            attributeNamespace: record.attributeNamespace,
                            oldValue: record.oldValue,
                        }
                    }),
                    observer,
                ),
            )
        }
    }
}

/**
 * Give the globals back after the remote UI tests. `bun test` runs every file in one process, and
 * the runtime tests that follow need Bun's own fetch, timers and sockets, not happy-dom's.
 */
export async function unregisterRemoteDom() {
    if (!registered || !GlobalRegistrator.isRegistered) return
    registered = false
    await GlobalRegistrator.unregister()
}
