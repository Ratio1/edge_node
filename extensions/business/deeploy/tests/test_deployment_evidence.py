"""Exercise the normal Deeploy dispatch and report paths with signed-replica doubles."""

import copy
import unittest
from unittest.mock import patch

from eth_abi import encode
from eth_utils import keccak
from ratio1.const.base import dAuth
from web3 import Web3
from web3.providers import BaseProvider

from extensions.business.deeploy import deployment_evidence as evidence
from extensions.business.deeploy.deployment_operations import (
  BLOCKED_OPERATION_ENDED, NODE_OPERATIONS_HKEY, OPERATIONS_HKEY, QUERY_STATELESS_ABORT,
  STATELESS_REPLACEMENT, failed_deploy_stopped, report_confirms_retirement,
)
from extensions.business.deeploy.tests.test_deployment_operations import CONFIG, Coordinator


OLD = Web3.to_checksum_address('0x' + '11' * 20)
NEW = Web3.to_checksum_address('0x' + '22' * 20)
OWNER = Web3.to_checksum_address('0x' + '33' * 20)
ND = Web3.to_checksum_address('0x' + '44' * 20)
PROXY = Web3.to_checksum_address('0x' + '55' * 20)
CONTROLLER = Web3.to_checksum_address('0x' + '66' * 20)
TX = '0x' + '12' * 32
BLOCK_HASH = '0x' + 'ab' * 32


def _config(revision):
  config = copy.deepcopy(CONFIG)
  config['OWNER'] = 'owner'
  config['DEEPLOY_SPECS'].update(job_id=1, revision=revision)
  return config


class HistoricalEvidenceTests(unittest.TestCase):
  def setUp(self):
    self.plugin = Coordinator()
    self.plugin.bc.node_address_to_eth_address = {'A': OLD, 'B': NEW}.__getitem__
    original_id = 'original-operation'
    self.pointer = dict(job_id='1', operation_id=original_id, coordinator='oracle', revision=1,
                        pipeline_cid='published-config', plan_cid='original-plan', deleted=False)
    self.prior = dict(self.plugin.operation(), operation_id=original_id, nodes=['A'],
                      instances={'A': [('RUNNER', 'worker')]}, plan_cid='original-plan',
                      sequence=4, phase='completed', outcome='succeeded')
    self.plugin.bc.sign(self.pointer)
    self.plugin.bc.sign(self.prior)
    self.plugin.storage['DEEPLOY_DEPLOYED_JOBS', '1'] = self.pointer
    self.plugin.storage[OPERATIONS_HKEY, 'prior'] = self.prior
    self.operation = dict(self.plugin.operation('update'), operation_id='new-operation', previous_revision=1,
                          target_revision=2, previous_pipeline_cid='published-config', mutation=STATELESS_REPLACEMENT,
                          handoff_previous_nodes=['A'], nodes=['A'], instances={'A': [('RUNNER', 'worker')]},
                          dispatched_nodes=[], repair_parent={'operation_id': 'a-different-review-parent'})
    self.published = {'A': _config(1)}
    self.plugin._deployment_plans['original-plan'] = {'configs': self.published}
    self.plugin._deployment_plans['plan'] = {'configs': {'A': _config(2)}, 'handoff_previous': self.published}

  def test_normal_start_relays_exact_canonical_authority_for_direct_slot(self):
    with patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'):
      self.plugin._send_operation_commands(self.operation, {'A': _config(2)}, 'deploy', 'start', {})
    node, config = self.plugin.commands[0]
    self.assertEqual(node, 'A')
    self.assertEqual(config['DEEPLOY_OPERATION']['predecessor'],
                     {'pointer': self.pointer, 'operation': self.prior, 'node_addr': 'A'})
    self.assertEqual(self.operation['dispatched_nodes'], ['A'])

  def test_signed_operation_fork_or_wrong_frozen_components_suppresses_evidence(self):
    self.plugin.storage[OPERATIONS_HKEY, 'fork'] = dict(self.prior, outcome='failed')
    self.assertIsNone(evidence.canonical_predecessor(self.plugin, self.operation, self.published))
    del self.plugin.storage[OPERATIONS_HKEY, 'fork']
    changed = {'A': _config(1)}
    changed['A']['PLUGINS'][0]['INSTANCES'][0]['INSTANCE_ID'] = 'another'
    self.assertIsNone(evidence.canonical_predecessor(self.plugin, self.operation, changed))
    self.plugin.storage[OPERATIONS_HKEY, 'prior'] = dict(self.prior, configs=self.published)
    self.assertIsNone(evidence.canonical_predecessor(self.plugin, self.operation, self.published))

  def test_later_start_can_attach_discovered_relink(self):
    self.operation.update(nodes=['B'], instances={'B': [('RUNNER', 'worker')]}, replacement_licenses={'B': [7, OWNER.lower()]})
    self.plugin.bc.get_network_data = lambda _network: {}
    def locate(_network, _slots, _targets, _published, result):
      result['B'] = {'node_addr': 'A', 'relink': {'tx_hash': TX, 'publication_block': 6}}

    with (patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'),
          patch.object(evidence, '_discover_relinks', side_effect=locate)):
      self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})
      self.assertNotIn('predecessor', self.plugin.commands[0][1]['DEEPLOY_OPERATION'])
      self.plugin._stateless_relink_lookup._inflight[1].result(timeout=2)
      self.plugin.now += 10
      self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})
    proof = self.plugin.commands[1][1]['DEEPLOY_OPERATION']['predecessor']
    self.assertEqual(proof, {'pointer': self.pointer, 'operation': self.prior, 'node_addr': 'A',
                             'relink': {'tx_hash': TX, 'publication_block': 6}})

  def test_late_query_uses_original_terminal_signature_and_exact_dispatch(self):
    self.operation.update(outcome='failed', recovery='blocked', blocked_phase='stopping_failed_rollout',
                          unconfirmed_nodes=['A', 'B'], dispatched_nodes=['A'],
                          error={'code': BLOCKED_OPERATION_ENDED}, abandoned_deploy_revocation_pending=True)
    original = copy.deepcopy(self.plugin._save_operation(self.operation, 'completed', 'Terminal rollout.'))
    self.operation.pop('abandoned_deploy_revocation_pending')
    self.plugin._save_operation(self.operation)
    self.plugin._query_stateless_abort(self.operation, ('A', 'B'))
    self.plugin._query_stateless_abort(self.operation, ('A', 'B'))
    self.assertEqual([node for node, _config in self.plugin.commands], ['A'])
    metadata = self.plugin.commands[0][1]['DEEPLOY_OPERATION']
    self.assertEqual((metadata['action'], metadata['attempt'], metadata['job_id'], metadata['node_addr']),
                     (QUERY_STATELESS_ABORT, 'deploy', 1, 'A'))
    self.assertEqual(metadata['terminal_operation'], original)
    self.assertNotIn('PLUGINS', self.plugin.commands[0][1])

  def test_only_latest_uncontradicted_exact_receipt_counts(self):
    self.operation.update(target_revision=1, dispatched_nodes=['A'])
    receipt = self.plugin.report(self.operation, 'A', 'stopped', sequence=4)
    receipt.update(job_id=1, instances=[], stop_disposition='never_started')
    self.assertTrue(failed_deploy_stopped(self.operation, 'A', self.plugin._node_operation_reports(self.operation, 'deploy')['A']))
    self.assertFalse(failed_deploy_stopped(dict(self.operation, dispatched_nodes=[]), 'A', receipt))
    self.assertFalse(report_confirms_retirement(receipt, self.operation['instances']['A']))
    for wrong in (True, '1', 2):
      self.assertFalse(failed_deploy_stopped(self.operation, 'A', dict(receipt, job_id=wrong)))
    unmarked = dict(receipt)
    unmarked.pop('stop_disposition')
    self.assertFalse(failed_deploy_stopped(self.operation, 'A', unmarked))
    self.plugin.storage[NODE_OPERATIONS_HKEY, 'other-peer'] = dict(receipt, status='stopping')
    self.assertEqual(self.plugin._node_operation_reports(self.operation, 'deploy'), {})
    self.plugin.storage[NODE_OPERATIONS_HKEY, 'other-peer'] = dict(
      unmarked, sequence=3, instances=[{'signature': 'RUNNER', 'instance_id': 'worker', 'status': 'ready'}])
    self.assertEqual(self.plugin._node_operation_reports(self.operation, 'deploy'), {})


class ArchiveRPC(BaseProvider):
  """Provide finalized archive responses through the installed SDK ABI and Web3 codec."""

  def __init__(self, competing_transfer=False):
    super().__init__()
    self.competing_transfer = competing_transfer
    self.log_queries = []

  @staticmethod
  def log(event, node, index):
    return dict(address=ND, blockNumber='0xc', blockHash=BLOCK_HASH, transactionHash=TX,
                transactionIndex='0x0', logIndex=hex(index), removed=False,
                topics=[Web3.to_hex(keccak(text=event)), '0x' + encode(['address'], [OWNER]).hex(), '0x' + '07'.zfill(64)],
                data='0x' + encode(['address'], [node]).hex())

  def make_request(self, method, params):
    if method == 'eth_chainId':
      value = '0x2105'
    elif method == 'eth_getBlockByNumber':
      block = 20 if params[0] == 'finalized' else int(params[0], 16)
      value = dict(number=hex(block), timestamp=hex(block * 2), hash=BLOCK_HASH)
    elif method == 'eth_call':
      payload, block = params
      worker = Web3.to_checksum_address('0x' + payload['data'][-40:])
      number = int(block, 16)
      if payload['to'] == CONTROLLER:
        value = '0x' + encode(['bool'], [number < 12 if worker == OLD else number >= 12]).hex()
      else:
        self.assert_proxy(payload)
        details = (1, 7, OWNER, worker, 0, 0, 0, 0, OWNER, False, 0, 0)
        value = '0x' + encode(['(uint8,uint256,address,address,uint256,uint256,uint256,uint256,address,bool,uint256,uint256)'], [details]).hex()
    elif method == 'eth_getLogs':
      self.log_queries.append(params[0])
      value = [self.log('UnlinkNode(address,uint256,address)', OLD, 3)]
    elif method == 'eth_getTransactionReceipt':
      logs = [self.log('UnlinkNode(address,uint256,address)', OLD, 3), self.log('LinkNode(address,uint256,address)', NEW, 4)]
      if self.competing_transfer:
        transfer = self.log('Transfer(address,address,uint256)', NEW, 5)
        transfer['topics'].insert(2, transfer['topics'][1])
        logs.append(transfer)
      value = dict(status='0x1', blockHash=BLOCK_HASH, blockNumber='0xc', transactionHash=TX, logs=logs)
    else:
      raise AssertionError(f'Unexpected archive RPC: {method}')
    return dict(jsonrpc='2.0', id=1, result=value)

  @staticmethod
  def assert_proxy(payload):
    if payload['to'] != PROXY:
      raise AssertionError('Registration call used the wrong chain contract')


class ArchiveLocatorTests(unittest.TestCase):
  def test_finalized_registration_transition_uses_exact_indexed_nd_events(self):
    keys = dAuth.EvmNetData
    network = {keys.DAUTH_RPC_KEY: 'http://isolated', keys.DAUTH_ND_ADDR_KEY: ND,
               keys.DAUTH_PROXYAPI_ADDR_KEY: PROXY, keys.DAUTH_CONTROLLER_ADDR_KEY: CONTROLLER}
    for competing_transfer in (False, True):
      rpc = ArchiveRPC(competing_transfer)
      result = {}
      with patch.object(Web3, 'HTTPProvider', return_value=rpc):
        evidence._discover_relinks(network, {OLD: 'old-slot'}, {NEW: ('new-slot', (7, OWNER.lower()))}, 12.5, result)
      if competing_transfer:
        self.assertEqual(result, {})
      else:
        self.assertEqual(result, {'new-slot': {'node_addr': 'old-slot', 'relink': {'tx_hash': TX, 'publication_block': 6}}})
      self.assertEqual(len(rpc.log_queries), 1)
      self.assertEqual(rpc.log_queries[0]['fromBlock'], rpc.log_queries[0]['toBlock'])


if __name__ == '__main__':
  unittest.main()
