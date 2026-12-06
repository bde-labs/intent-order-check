"""Closed JSON schema and literal validation."""
import re
from typing import Any, Callable, NoReturn

MAX = (1 << 256) - 1

class SchemaError(ValueError):
    pass

def fail(path: str, message: str) -> NoReturn:
    raise SchemaError(f'{path}: {message}')

def obj(value: Any, required: tuple[str, ...], optional: tuple[str, ...] = (), path: str = 'order') -> None:
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        fail(path, 'missing or unknown keys, or expected object')

def string(value: Any, path: str) -> None:
    if not isinstance(value, str): fail(path, 'expected string')

def integer(value: Any, path: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool): fail(path, 'expected integer')

def hexa(value: Any, path: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r'0x([0-9a-fA-F]{2})*', value) is None: fail(path, 'expected even-length 0x hex string')

def decimal(value: Any, path: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r'0|[1-9][0-9]*', value) is None or len(value) > 78 or int(value) > MAX: fail(path, 'expected uint256 decimal string')

def array(value: Any, path: str) -> None:
    if not isinstance(value, list): fail(path, 'expected list')

def choice(value: Any, path: str, const: Callable[[Any, str], None]) -> None:
    obj(value, (), ('const', 'var'), path)
    if len(value) != 1: fail(path, 'expected exactly one of const or var')
    if 'const' in value: const(value['const'], path + '.const')
    else: integer(value['var'], path + '.var')

def validate(order: Any) -> dict[str, Any]:
    obj(order, ('steps', 'variables', 'payments'), ('assumptions', 'stated'))
    for key in ('steps', 'variables', 'payments'):
        array(order[key], key)
    if 'assumptions' in order: array(order['assumptions'], 'assumptions')
    if order.get('stated') is not None:
        obj(order['stated'], ('plan',), path='stated'); array(order['stated']['plan'], 'stated.plan')
        for x in order['stated']['plan']: string(x, 'stated.plan')
    def args(items: Any, path: str) -> None:
        array(items, path)
        for i, x in enumerate(items): choice(x, f'{path}[{i}]', hexa)
    attrs = {'NeedsStep': ('stepIdx',), 'NeedsVariable': ('varIdx',), 'SpendsERC20': ('token','amount','spender','recipient'), 'SpendsGas': ('amount',), 'RevertPolicy': ('policy','expectedReason'), 'TimingBounds': ('field','lowerBound','upperBound')}
    roles = {'PaymentRecipient': (), 'PaymentChain': (), 'StepCaller': ('stepIdx',), 'ExecutionOutput': ('field','stepIdx'), 'Witness': ('kind','data','variables'), 'Query': ('target','selector','arguments','blockNumber'), 'QueryEvents': ('emitter','topicMatch','topics','blockNumber')}
    def typed(x: Any, discriminator: str, variants: dict[str, tuple[str, ...]], path: str) -> None:
        if not isinstance(x, dict) or not isinstance(x.get(discriminator), str) or x[discriminator] not in variants: fail(path, 'unknown or missing ' + discriminator)
        obj(x, (discriminator,) + variants[x[discriminator]], path=path)
    def fields(x: dict[str, Any], path: str) -> None:
        for k, v in x.items():
            p = path + '.' + k
            if k in ('target','selector','token','spender','recipient','expectedReason','data','emitter','sender'): hexa(v,p)
            elif k in ('stepIdx','varIdx','recipientVarIdx','onStepIdx','topicMatch'): integer(v,p)
            elif k in ('policy','field','kind','name'): string(v,p)
            elif k in ('amount','lowerBound','upperBound'):
                if v is not None or k == 'amount': choice(v,p,decimal)
            elif k == 'blockNumber':
                if v is not None: decimal(v,p)
            elif k == 'estimatedDelaySeconds': decimal(v,p)
            elif k == 'arguments': args(v,p)
            elif k == 'variables':
                array(v,p)
                for n in v: integer(n,p)
            elif k == 'topics':
                array(v,p)
                if len(v) != 4: fail(p,'expected four topics')
                for topic in v:
                    if topic is not None: hexa(topic,p)
    for i, step in enumerate(order['steps']):
        p=f'steps[{i}]'; obj(step, ('target','selector','arguments','attributes'), path=p); fields(step,p); array(step['attributes'],p+'.attributes')
        for j, a in enumerate(step['attributes']):
            q=f'{p}.attributes[{j}]'; typed(a,'type',attrs,q); fields(a,q)
    for i, v in enumerate(order['variables']):
        p=f'variables[{i}]'; typed(v,'role',roles,p); fields(v,p)
    for i, payment in enumerate(order['payments']):
        p=f'payments[{i}]'; typed(payment,'type',{'ERC20': ('token','sender','amount','recipientVarIdx','onStepIdx','estimatedDelaySeconds')},p); fields(payment,p)
    for i, a in enumerate(order.get('assumptions', [])):
        p=f'assumptions[{i}]'; obj(a,('name','data'),path=p); fields(a,p)
    return order
