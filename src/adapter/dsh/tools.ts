/** DSH 0.2 admission and 0.3 root registries. Neither path changes host methods. */
import type { Agent, AssembleContext, Context, ToolActivationContext, ToolDefinition, ToolExecution, ToolRuntime } from './types.js'

type Source = { get(name: string, scope?: object): ToolDefinition | undefined; getAll(scope?: object): readonly ToolDefinition[] }
type Registry = Source & { include(source: Source): () => void }
type Legacy = {
  definitions(scope?: object, step?: object): readonly ToolDefinition[]
  executable(name: string, scope?: object, step?: object): ToolDefinition | undefined
  resolve(context: ToolActivationContext): Promise<{ dispose(): void }>
  register(tool: ToolDefinition, options: { when(context: ToolActivationContext): Promise<boolean> }): () => void
}
type Step = { agent: object; declarations: readonly ToolDefinition[] }
type StepContext = { toolStep?: Step; toolSet?: object }

/** Each host supplies one of these two public APIs. */
export function hasRegistry(tools: ToolRuntime): tools is ToolRuntime & Registry {
  return 'include' in tools && typeof tools.include === 'function' && 'getAll' in tools && typeof tools.getAll === 'function'
}

type ProbeStep = AssembleContext extends { toolStep?: infer T } ? T : Step

/** RC1 emits PTC instructions only for a captured step. Use the current Agent root for read-only checks. */
export async function presentationStep(agent: Agent): Promise<{ toolStep?: ProbeStep }> {
  const tools = agent.ctx?.get('tools')
  if (!tools || !hasRegistry(tools)) return {}
  const pipeline: {
    ToolExecutionPipeline: unknown
    ToolStep?: { capture(source: Pick<Registry, 'getAll'>, agent: Agent): ProbeStep }
  } = await import('@deepseek-ai/dsh-tools/pipeline')
  if (!pipeline.ToolStep) throw new Error('DSH registry requires ToolStep.capture for presentation checks')
  return { toolStep: pipeline.ToolStep.capture(tools, agent) }
}

export function stepOf(context: object): object | undefined {
  const step: StepContext = context
  return step.toolStep ?? step.toolSet
}

export function definitions(tools: ToolRuntime, scope?: object, step?: object): readonly ToolDefinition[] {
  if (!hasRegistry(tools)) return (tools as ToolRuntime & Legacy).definitions(scope, step)
  if (!step) return tools.getAll(scope)
  const captured = step as Step
  return captured.agent === scope ? captured.declarations : []
}

export function executable(tools: ToolRuntime, name: string, scope?: object, step?: object): ToolDefinition | undefined {
  if (!hasRegistry(tools)) return (tools as ToolRuntime & Legacy).executable(name, scope, step)
  if (!step) return tools.get(name, scope)
  return definitions(tools, scope, step).find(tool => tool.name === name)
}

/** A program call executes a binding, absent from the root declarations. */
export function invoked(tools: ToolRuntime, exec: ToolExecution, name: string): ToolDefinition | undefined {
  if (hasRegistry(tools)) return (exec as ToolExecution & { definition?: ToolDefinition }).definition
  return executable(tools, name, exec.agent, stepOf(exec))
}

export function parentToken(exec: ToolExecution): symbol | undefined {
  const parent = exec.parent as symbol | { token: symbol } | undefined
  return typeof parent === 'symbol' ? parent : parent?.token
}

export async function admittedTools(tools: ToolRuntime, activation: ToolActivationContext): Promise<readonly ToolDefinition[]> {
  if (hasRegistry(tools)) return tools.getAll(activation.agent)
  const step = await (tools as ToolRuntime & Legacy).resolve(activation)
  try { return definitions(tools, activation.agent, step) } finally { step.dispose() }
}

const contributions = new WeakMap<Agent, Set<ToolDefinition>>()

/** Only definitions contributed by this plugin for this Agent qualify as replacements. */
export function offered(agent: Agent, name: string): ToolDefinition | undefined {
  return [...contributions.get(agent) ?? []].find(tool => tool.name === name)
}

/** Root selection is sampled outside source lookups to avoid recursion into ctx.tools. */
export function offer(ctx: Context, tool: ToolDefinition, agent: Agent,
  enabled: (program: boolean) => boolean, legacy: (context: ToolActivationContext) => Promise<boolean>): () => void {
  const tools = ctx.get('tools')!
  if (!hasRegistry(tools)) return (tools as ToolRuntime & Legacy).register(tool, { when: legacy })
  let program: boolean | undefined
  const refresh = () => {
    program = undefined
    try {
      const entries = tools.getAll(agent)
      program = entries.length === 1 && entries[0]?.name === 'run_code'
    } catch (error) {
      if ((error as { code?: string })?.code !== 'TOOL_REGISTRY_UNAVAILABLE') throw error
    }
  }
  refresh()
  const stop = ctx.on('tools/change', refresh, { global: true })
  const visible = (scope?: object) => scope === undefined || (scope === agent && program !== undefined && enabled(program))
  const owned = contributions.get(agent) ?? new Set<ToolDefinition>()
  contributions.set(agent, owned)
  owned.add(tool)
  try {
    const remove = tools.include({
      get: (name, scope) => name === tool.name && visible(scope) ? tool : undefined,
      getAll: scope => visible(scope) ? [tool] : [],
    })
    return () => { owned.delete(tool); stop(); remove() }
  } catch (error) { owned.delete(tool); stop(); throw error }
}
