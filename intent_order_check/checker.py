"""Order diagnostics and deterministic dependency planning."""
import re
from typing import Any
from .erc7930 import decode_erc7930
from .framed_abi import classify_framed_abi
from .schema import MAX, validate

Finding = tuple[str, str, str, str]
Order = dict[str, Any]
Node = tuple[str, int]
Edge = tuple[Node, Node]


def _addresses(order: Order) -> list[Finding]:
    steps, variables, payments = order['steps'], order['variables'], order['payments']
    findings: list[Finding] = []
    def emit(path: str, phase: str, severity: str, message: str) -> None:
        findings.append((path, phase, severity, message))
    def address(path: str, value: str) -> None:
        for severity, message in decode_erc7930(bytes.fromhex(value[2:]), require_address=True): emit(path, 'interop-address', severity, message)
    for i, step in enumerate(steps):
        p=f'steps[{i}]'; address(p+'.target', step['target'])
        for j, a in enumerate(step['attributes']):
            if a['type'] == 'SpendsERC20':
                for k in ('token','spender','recipient'): address(f'{p}.attributes[{j}].{k}',a[k])
    for i, v in enumerate(variables):
        if v['role'] in ('Query','QueryEvents'):
            k = 'target' if v['role'] == 'Query' else 'emitter'; address(f'variables[{i}].{k}',v[k])
    for i, payment in enumerate(payments):
        for k in ('token','sender'): address(f'payments[{i}].{k}',payment[k])
    return findings


def _framing(order: Order) -> list[Finding]:
    steps, variables = order['steps'], order['variables']
    findings: list[Finding] = []
    def emit(path: str, phase: str, severity: str, message: str) -> None:
        findings.append((path, phase, severity, message))
    def arguments(path: str, args: list[dict[str, Any]]) -> None:
        for i, arg in enumerate(args):
            if 'const' in arg:
                severity, msg = classify_framed_abi(bytes.fromhex(arg['const'][2:])); emit(f'{path}[{i}]','framed-abi',severity,msg)
    for i, step in enumerate(steps): arguments(f'steps[{i}].arguments',step['arguments'])
    for i, v in enumerate(variables):
        if v['role'] == 'Query': arguments(f'variables[{i}].arguments',v['arguments'])
    return findings


def _shape(order: Order) -> list[Finding]:
    steps, variables, payments = order['steps'], order['variables'], order['payments']
    findings: list[Finding] = []
    def emit(path: str, phase: str, severity: str, message: str) -> None:
        findings.append((path, phase, severity, message))
    def error(path: str, msg: str) -> None: emit(path,'order-shape','error',msg)
    def idx(path: str, value: int, count: int) -> None:
        if not 0 <= value < count: error(path, f'index {value} out of range')
    def var(path: str, value: dict[str, Any] | None) -> None:
        if value is not None and 'var' in value: idx(path+'.var',value['var'],len(variables))
    def argvars(path: str, args: list[dict[str, Any]]) -> None:
        for i, arg in enumerate(args): var(f'{path}[{i}]',arg)
    def selector(path: str, value: str) -> None:
        if len(bytes.fromhex(value[2:])) != 4: error(path,'selector must be 4 bytes')
    for i, step in enumerate(steps):
        p=f'steps[{i}]'; selector(p+'.selector',step['selector']); argvars(p+'.arguments',step['arguments']); gas=0; timing=set()
        for j, a in enumerate(step['attributes']):
            q=f'{p}.attributes[{j}]'; t=a['type']
            if t == 'NeedsStep': idx(q+'.stepIdx',a['stepIdx'],len(steps))
            if t == 'NeedsVariable': idx(q+'.varIdx',a['varIdx'],len(variables))
            if t in ('SpendsERC20','SpendsGas'): var(q+'.amount',a['amount'])
            if t == 'SpendsGas':
                gas+=1
                if gas > 1: error(q,'multiple SpendsGas attributes')
            if t == 'RevertPolicy' and a['policy'] not in ('ignore','abort'): error(q+'.policy','invalid revert policy')
            if t == 'TimingBounds':
                field=a['field']
                if field not in ('block.number','block.timestamp'): error(q+'.field','invalid timing field')
                else:
                    if field in timing: emit(q,'order-shape','warn','duplicate TimingBounds field')
                    timing.add(field)
                lo, hi = a['lowerBound'], a['upperBound']
                var(q+'.lowerBound',lo); var(q+'.upperBound',hi)
                if lo is None and hi is None: emit(q,'order-shape','warn','both timing bounds are null')
                if lo is not None and hi is not None and 'const' in lo and 'const' in hi and int(lo['const']) > int(hi['const']): error(q,'lower bound exceeds upper bound')
    for i, v in enumerate(variables):
        p=f'variables[{i}]'; role=v['role']
        if role in ('StepCaller','ExecutionOutput'): idx(p+'.stepIdx',v['stepIdx'],len(steps))
        if role == 'ExecutionOutput' and v['field'] not in ('block.number','block.timestamp','receipt.effectiveGasPrice'): error(p+'.field','invalid execution output field')
        if role == 'Witness':
            if not v['kind']: error(p+'.kind','witness kind must not be empty')
            for j, n in enumerate(v['variables']): idx(f'{p}.variables[{j}]',n,len(variables))
        if role == 'Query': selector(p+'.selector',v['selector']); argvars(p+'.arguments',v['arguments'])
        if role == 'QueryEvents':
            mask=v['topicMatch']
            if not 0 <= mask <= 15: error(p+'.topicMatch','topicMatch must be in 0..15')
            for j, topic in enumerate(v['topics']):
                if 0 <= mask <= 15 and (topic is not None) != bool(mask & (1 << j)): error(f'{p}.topics[{j}]','topic does not match bitmask')
                if topic is not None and len(bytes.fromhex(topic[2:])) != 32: error(f'{p}.topics[{j}]','topic must be 32 bytes')
        if role in ('Query','QueryEvents') and (v['blockNumber'] is None or int(v['blockNumber']) == MAX): emit(p+'.blockNumber','order-shape','info','block number is latest')
    for i, payment in enumerate(payments):
        p=f'payments[{i}]'; idx(p+'.onStepIdx',payment['onStepIdx'],len(steps)); n=payment['recipientVarIdx']; idx(p+'.recipientVarIdx',n,len(variables)); var(p+'.amount',payment['amount'])
        if 0 <= n < len(variables) and variables[n]['role'] != 'PaymentRecipient': error(p+'.recipientVarIdx','recipient variable must have PaymentRecipient role')
    for i, a in enumerate(order.get('assumptions',[])):
        if not a['name']: error(f'assumptions[{i}].name','assumption name must not be empty')
    return findings


def _node_key(node: Node) -> tuple[int, int]:
    return (0 if node[0] == 's' else 1, node[1])


def _node_name(node: Node) -> str:
    return f'{node[0]}{node[1]}'


def _graph(nodes: list[Node], es: set[Edge]) -> tuple[dict[Node, list[Node]], dict[Node, int]]:
    out={n:[] for n in nodes}; indegree={n:0 for n in nodes}
    for u,v in es: out[u].append(v); indegree[v]+=1
    for values in out.values(): values.sort(key=_node_key)
    return out,indegree
def _cycle(nodes: list[Node], es: set[Edge]) -> list[Node] | None:
    out,_=_graph(nodes, es); color={n:0 for n in nodes}; stack=[]; positions={}
    # Iterative DFS handles large orders without a recursion limit.
    for root in nodes:
        if color[root]: continue
        color[root]=1; positions[root]=0; stack.append(root); frames=[iter(out[root])]
        while frames:
            try: nxt=next(frames[-1])
            except StopIteration:
                frames.pop(); done=stack.pop(); del positions[done]; color[done]=2; continue
            if color[nxt] == 1:
                found=stack[positions[nxt]:]; at=min(range(len(found)),key=lambda i:_node_key(found[i])); found=found[at:]+found[:at]; return found+[found[0]]
            if color[nxt] == 0:
                color[nxt]=1; positions[nxt]=len(stack); stack.append(nxt); frames.append(iter(out[nxt]))
    return None


def _dependencies(order: Order) -> tuple[list[Finding], list[str] | None]:
    steps, variables = order['steps'], order['variables']
    findings: list[Finding] = []
    def emit(path: str, phase: str, severity: str, message: str) -> None:
        findings.append((path, phase, severity, message))
    nodes=[('s',i) for i in range(len(steps))]+[('v',i) for i in range(len(variables))]
    edges: set[Edge] = set(); references: list[tuple[Edge, str]] = []
    def edge_var(value: dict[str, Any] | None, dest: Node, path: str | None = None) -> None:
        if value is not None and 'var' in value and 0 <= value['var'] < len(variables):
            edge=(('v',value['var']),dest); edges.add(edge)
            if path: emit(path,'dependency-plan','info','TimingBounds variable dependency; ERC-7683 is silent on this edge')
    for i, step in enumerate(steps):
        dest=('s',i)
        for arg in step['arguments']: edge_var(arg,dest)
        for j, a in enumerate(step['attributes']):
            p=f'steps[{i}].attributes[{j}]'; t=a['type']
            if t == 'NeedsStep' and 0 <= a['stepIdx'] < len(steps): edges.add((('s',a['stepIdx']),dest))
            if t == 'NeedsVariable' and 0 <= a['varIdx'] < len(variables): edges.add((('v',a['varIdx']),dest))
            if t == 'SpendsGas': edge_var(a['amount'],dest)
            if t == 'TimingBounds':
                for k in ('lowerBound','upperBound'): edge_var(a[k],dest,p+'.'+k)
            if t == 'SpendsERC20' and 'var' in a['amount'] and 0 <= a['amount']['var'] < len(variables): references.append(((('v',a['amount']['var']),dest),p))
    for i, v in enumerate(variables):
        dest=('v',i); role=v['role']
        if role == 'ExecutionOutput' and 0 <= v['stepIdx'] < len(steps): edges.add((('s',v['stepIdx']),dest))
        if role == 'Witness':
            for n in v['variables']:
                if 0 <= n < len(variables): edges.add((('v',n),dest))
        if role == 'Query':
            for arg in v['arguments']: edge_var(arg,dest)
    out, indegree=_graph(nodes, edges); wave=sorted((n for n in nodes if indegree[n]==0),key=_node_key); plan=[]
    while wave:
        following=[]
        for u in wave:
            plan.append(u)
            for v in out[u]:
                indegree[v]-=1
                if indegree[v]==0: following.append(v)
        wave=sorted(following,key=_node_key)
    if len(plan) != len(nodes):
        path=_cycle(nodes, edges); emit('order','dependency-plan','error','hard dependency cycle: '+' -> '.join(map(_node_name,path))); return sorted(findings, key=_finding_order),None
    refcycle=_cycle(nodes, edges | {e for e,_ in references})
    if refcycle:
        cycle_edges=set(zip(refcycle,refcycle[1:])); anchor=next(p for e,p in references if e in cycle_edges)
        emit(anchor,'dependency-plan','warn','reference-rule cycle if SpendsERC20 amount is treated as hard dependency: '+' -> '.join(map(_node_name,refcycle)))
    stated=order.get('stated')
    if stated is not None:
        proposed=stated['plan']; expected={_node_name(n) for n in nodes}; pos={n:i for i,n in enumerate(proposed)}
        if len(proposed)!=len(nodes) or set(proposed)!=expected or any(pos[_node_name(u)] >= pos[_node_name(v)] for u,v in edges): emit('stated.plan','dependency-plan','error','stated plan must be a topological permutation of all nodes')
    return sorted(findings, key=_finding_order),[_node_name(n) for n in plan]


def _finding_order(finding: Finding) -> tuple[int, int, int, int]:
    path = finding[0]
    match = re.fullmatch(r'steps\[(\d+)\]\.attributes\[(\d+)\](?:\.(lowerBound|upperBound))?', path)
    if match:
        bound = {'lowerBound': 0, 'upperBound': 1}.get(match[3], -1)
        return (0, int(match[1]), int(match[2]), bound)
    if path == 'order':
        return (1, 0, 0, 0)
    return (2, 0, 0, 0)  # stated.plan


def check_order(order: Order) -> tuple[list[Finding], list[str] | None]:
    validate(order)
    findings = _addresses(order) + _framing(order) + _shape(order)
    dependency_findings, plan = _dependencies(order)
    return findings + dependency_findings, plan
