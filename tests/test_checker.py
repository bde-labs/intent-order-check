import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from intent_order_check import check_order, decode_erc7930, classify_framed_abi, SchemaError
from intent_order_check.schema import validate

ROOT=Path(__file__).resolve().parent.parent
MAX=str(2**256-1)
ADDR='0x00010000010114'+'11'*20
W=lambda x: x.to_bytes(32,'big')

def sample(name): return json.loads((ROOT/'samples'/f'{name}.json').read_text())
def step(**kwargs):
    result={'target':ADDR,'selector':'0x12345678','arguments':[],'attributes':[]}; result.update(kwargs); return result
def order(steps=None, variables=None): return {'steps':steps or [], 'variables':variables or [], 'payments':[]}
def cli(*args): return subprocess.run([sys.executable,'-B','-m','intent_order_check',*args],cwd=ROOT,capture_output=True,text=True)

def envelope(chain, ref, addr): return b'\x00\x01'+chain.to_bytes(2,'big')+bytes([len(ref)])+ref+bytes([len(addr)])+addr

class CheckerTests(unittest.TestCase):
    def test_erc7930_spec_examples(self):
        evm_address = bytes.fromhex('d8da6bf26964af9d7eed9e03e53415d37aa96045')
        solana_ref = bytes.fromhex('45296998a6f8e2a784db5d9f95e18fc23f70441a1039446801089879b08c7ef0')
        solana_address = bytes.fromhex('05333498d5aea4ae009585c43f7b8c30df8e70187d4a713d134f977fc8dfe0b5')
        examples = [
            (envelope(0, b'\x01', evm_address), []),
            (envelope(2, solana_ref, solana_address), [('info', 'opaque chain type 0x0002 (chainRefLen=32, addrLen=32)')]),
            (envelope(0, b'', evm_address), []),
            (envelope(2, solana_ref, b''), [('info', 'opaque chain type 0x0002 (chainRefLen=32, addrLen=0)')]),
        ]
        for raw, expected in examples:
            self.assertEqual(decode_erc7930(raw), expected)
    def test_erc7930_rejects(self):
        good=envelope(0,b'\x01',bytes(20))
        for raw in (good+b'\x00',b'\x00',b'\x00\x01\x00',envelope(0,b'',b''),envelope(0,b'\x00\x01',bytes(20)),envelope(0,b'\x00',bytes(20)),b'\x80\x01'):
            self.assertTrue(any(s=='error' for s,_ in decode_erc7930(raw)))
        self.assertEqual(decode_erc7930(envelope(0,b'\x01',bytes(19)))[0][0],'warn')
    def test_chain_identifier_not_allowed_as_target(self):
        for chain, ref in [(0,b'\x01'),(2,bytes(32))]:
            findings,_=check_order(order([step(target='0x'+envelope(chain,ref,b'').hex())])); self.assertTrue(any(f[2]=='error' for f in findings)); self.assertEqual(any('opaque' in f[3] for f in findings),chain==2)
    def test_framed_static_uint_5(self): self.assertIn('static',classify_framed_abi(W(64)+W(5)+W(0))[1])
    def test_framed_uint_96_is_static_not_dynamic(self): self.assertIn('static',classify_framed_abi(W(64)+W(96)+W(0))[1])
    def test_framed_dynamic_bytes(self):
        prefix=W(64)+W(96)+W(0)
        for data in (W(0),W(3)+b'abc'+bytes(29)): self.assertIn('dynamic',classify_framed_abi(prefix+data)[1])
    def test_framed_bad_suffix_and_length(self):
        for raw in (W(64)+W(5)+W(1),W(1)+W(5)+W(0),bytes(95),W(64)+W(96)+W(0)+b'1'):
            self.assertEqual(classify_framed_abi(raw)[0],'error')
    def test_indices_roles_and_topic_mask(self):
        attrs=[{'type':'NeedsStep','stepIdx':9},{'type':'NeedsVariable','varIdx':-1},{'type':'SpendsGas','amount':{'var':9}},{'type':'SpendsGas','amount':{'const':'1'}},{'type':'RevertPolicy','policy':'bad','expectedReason':'0x'},{'type':'TimingBounds','field':'bad','lowerBound':None,'upperBound':None},{'type':'TimingBounds','field':'block.number','lowerBound':{'const':'3'},'upperBound':{'const':'2'}},{'type':'TimingBounds','field':'block.number','lowerBound':{'var':0},'upperBound':None}]
        vs=[{'role':'PaymentChain'},{'role':'ExecutionOutput','stepIdx':9,'field':'bad'},{'role':'Witness','kind':'','data':'0x','variables':[9]},{'role':'Query','target':ADDR,'selector':'0x00','arguments':[{'var':-1}],'blockNumber':MAX},{'role':'QueryEvents','emitter':ADDR,'topicMatch':1,'topics':[None,'0x01',None,None],'blockNumber':None},{'role':'QueryEvents','emitter':ADDR,'topicMatch':16,'topics':['0x01',None,None,None],'blockNumber':'0'}]
        o=order([step(selector='0x',arguments=[{'var':5}],attributes=attrs)],vs); o['assumptions']=[{'name':'','data':'0x'}]; o['payments']=[{'type':'ERC20','token':ADDR,'sender':ADDR,'amount':{'var':99},'recipientVarIdx':0,'onStepIdx':9,'estimatedDelaySeconds':'0'}]
        findings,_=check_order(o)
        expected = [
            ('steps[0].selector', 'order-shape', 'error', 'selector must be 4 bytes'),
            ('steps[0].attributes[0].stepIdx', 'order-shape', 'error', 'out of range'),
            ('steps[0].attributes[1].varIdx', 'order-shape', 'error', 'out of range'),
            ('steps[0].attributes[2].amount.var', 'order-shape', 'error', 'out of range'),
            ('steps[0].attributes[3]', 'order-shape', 'error', 'multiple SpendsGas'),
            ('steps[0].attributes[4].policy', 'order-shape', 'error', 'invalid revert policy'),
            ('steps[0].attributes[5].field', 'order-shape', 'error', 'invalid timing field'),
            ('steps[0].attributes[5]', 'order-shape', 'warn', 'both timing bounds are null'),
            ('steps[0].attributes[6]', 'order-shape', 'error', 'lower bound exceeds upper bound'),
            ('steps[0].attributes[7]', 'order-shape', 'warn', 'duplicate TimingBounds'),
            ('variables[1].stepIdx', 'order-shape', 'error', 'out of range'),
            ('variables[1].field', 'order-shape', 'error', 'invalid execution output field'),
            ('variables[2].kind', 'order-shape', 'error', 'witness kind must not be empty'),
            ('variables[2].variables[0]', 'order-shape', 'error', 'out of range'),
            ('variables[3].selector', 'order-shape', 'error', 'selector must be 4 bytes'),
            ('variables[3].arguments[0].var', 'order-shape', 'error', 'out of range'),
            ('variables[3].blockNumber', 'order-shape', 'info', 'latest'),
            ('variables[4].topics[0]', 'order-shape', 'error', 'bitmask'),
            ('variables[4].topics[1]', 'order-shape', 'error', 'bitmask'),
            ('variables[4].topics[1]', 'order-shape', 'error', '32 bytes'),
            ('variables[4].blockNumber', 'order-shape', 'info', 'latest'),
            ('variables[5].topicMatch', 'order-shape', 'error', '0..15'),
            ('variables[5].topics[0]', 'order-shape', 'error', '32 bytes'),
            ('payments[0].onStepIdx', 'order-shape', 'error', 'out of range'),
            ('payments[0].amount.var', 'order-shape', 'error', 'out of range'),
            ('payments[0].recipientVarIdx', 'order-shape', 'error', 'PaymentRecipient'),
            ('assumptions[0].name', 'order-shape', 'error', 'assumption name must not be empty'),
            ('steps[0].attributes[7].lowerBound', 'dependency-plan', 'info', 'silent'),
        ]
        for path, phase, severity, message in expected:
            with self.subTest(path=path, message=message):
                self.assertTrue(any(f[:3] == (path, phase, severity) and message in f[3] for f in findings))
    def test_dutch_auction_plan_and_reference_warn(self):
        f,p=check_order(sample('dutch_auction')); self.assertEqual(p,['s0','v0','v1','s1','v2']); self.assertTrue(any(x[0]=='steps[1].attributes[0]' and x[2]=='warn' and 'reference-rule cycle' in x[3] for x in f)); self.assertFalse(any(x[2]=='error' for x in f))
        spending={'type':'SpendsERC20','token':ADDR,'spender':ADDR,'recipient':ADDR,'amount':{'var':0}}
        timing={'type':'TimingBounds','field':'block.number','lowerBound':{'var':0},'upperBound':None}
        o=order([step(attributes=[spending]), step(attributes=[timing])], [{'role':'ExecutionOutput','field':'block.number','stepIdx':0}])
        findings,plan=check_order(o)
        dependency=[f for f in findings if f[1]=='dependency-plan']
        self.assertEqual([f[0] for f in dependency], ['steps[0].attributes[0]', 'steps[1].attributes[0].lowerBound'])
        self.assertIn('reference-rule cycle', dependency[0][3])
        self.assertIn('silent', dependency[1][3])
        self.assertEqual(plan, ['s0', 'v0', 's1'])
    def test_true_cycle_errors(self):
        f,p=check_order(sample('true_cycle')); self.assertIsNone(p); self.assertIn('s0 -> v0 -> s0',f[-1][3])
        o=order([step(attributes=[{'type':'NeedsStep','stepIdx':0}]),step(attributes=[{'type':'NeedsStep','stepIdx':0}])]); f,p=check_order(o); self.assertIsNone(p); self.assertIn('s0 -> s0',f[-1][3])
    def test_stated_plan_invalid(self):
        o=sample('dutch_auction')
        for plan in (['s0','v0','v1','s1','x'],['s0','v0','v1','s1','s1'],['s0'],['s1','s0','v0','v1','v2']):
            o['stated']={'plan':plan}; self.assertTrue(any(f[0]=='stated.plan' for f in check_order(o)[0]))
        o['stated']={'plan':['v1','v0','s0','s1','v2']}; self.assertFalse(any(f[0]=='stated.plan' for f in check_order(o)[0]))
    def test_bad_hex_exit_2(self):
        for value in ('0xnothex','0x1','0X00','0x00\n'):
            o=order([step(target=value)]); self.assertRaises(SchemaError,validate,o)
        for value in ('1\n','-1',str(2**256)):
            o=order([step(attributes=[{'type':'SpendsGas','amount':{'const':value}}])]); self.assertRaises(SchemaError,validate,o)
        invalid=[order([step(extra=1)]),order([step(attributes=[{'type':'bad'}])]),order(variables=[{'role':'bad'}]),order([step(attributes=[{'type':'NeedsStep','stepIdx':True}])]),order(variables=[{'role':'QueryEvents','emitter':ADDR,'topicMatch':0,'topics':[],'blockNumber':None}])]
        bad_payment=order(); bad_payment['payments']=[{'type':'bad'}]; invalid.append(bad_payment)
        for o in invalid: self.assertRaises(SchemaError,validate,o)
        self.assertEqual(cli('samples/bad_hex.json').returncode,2)
        # parse_constant is also rejected by the command line parser.
        from intent_order_check.cli import main
        from unittest.mock import patch, mock_open
        with patch('sys.argv',['checker','input']), patch('builtins.open',mock_open(read_data='{"steps": NaN}')), patch('sys.stderr'):
            self.assertEqual(main(),2)
    def test_cli_missing_arg_exit_2(self):
        for args in ((),('a','b'),('--unknown',),('--he',),('missing.json',)): self.assertEqual(cli(*args).returncode,2)
        self.assertEqual(cli('--help').returncode,0)
    def test_cli_clean_sample_exit_0(self):
        for name, plan in [('clean','v0 v1 s0'),('dutch_auction','s0 v0 v1 s1 v2')]:
            r=cli('samples/'+name+'.json'); self.assertEqual(r.returncode,0); self.assertIn('plan: '+plan,r.stdout)
    def test_cli_bad_sample_exit_1(self):
        for name, message in [('true_cycle','s0 -> v0 -> s0'),('bad_addresses','opaque'),('bad_framing','suffix word is non-zero')]:
            r=cli('samples/'+name+'.json'); self.assertEqual(r.returncode,1); self.assertIn(message,r.stdout)

if __name__ == '__main__': unittest.main()
