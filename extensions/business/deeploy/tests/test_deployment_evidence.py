"""Exercise the normal Deeploy dispatch and report paths with signed-replica doubles."""

import copy
import time
import unittest
from unittest.mock import patch

from eth_abi import encode
from eth_utils import keccak
from ratio1.const.base import dAuth
from web3 import Web3
from web3.providers import BaseProvider

from extensions.business.deeploy import deployment_evidence as evidence
from extensions.business.deeploy.deployment_mutations import _DeploymentMutationsMixin
from extensions.business.deeploy.deployment_operations import (
  BLOCKED_OPERATION_ENDED, NODE_OPERATIONS_HKEY, OPERATIONS_HKEY, QUERY_STATELESS_ABORT,
  STATELESS_REPLACEMENT, failed_deploy_stopped, handoff_retirement, report_confirms_retirement,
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
    self.assertNotIn('TIME', config)  # Ordinary cmdapi stamping still applies to direct commands.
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

  def test_pre_november_6_pointer_binds_the_original_snapshot_and_canonical_roster(self):
    self.pointer.pop('plan_cid')  # The original writer's separate pointer had no execution plan field.
    self.plugin.bc.sign(self.pointer)
    canonical = _config(1)
    canonical['DEEPLOY_SPECS'].update(current_target_nodes=['A'], secret_revision='original-operation:deploy')
    self.plugin.get_pipeline_from_r1fs = lambda cid, **_kw: canonical if cid == self.pointer['pipeline_cid'] else None
    canonical['DEEPLOY_SPECS']['current_target_nodes'] = ['B']
    self.assertIsNone(evidence.canonical_predecessor(self.plugin, self.operation, self.published))
    canonical['DEEPLOY_SPECS']['current_target_nodes'] = ['A']
    self.plugin.storage[OPERATIONS_HKEY, 'other-completion'] = dict(self.prior, sequence=3, plan_cid='conflicting-plan')
    self.assertIsNone(evidence.canonical_predecessor(self.plugin, self.operation, self.published))
    del self.plugin.storage[OPERATIONS_HKEY, 'other-completion']
    with patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'):
      self.plugin._send_operation_commands(self.operation, {'A': _config(2)}, 'deploy', 'start', {})
    proof = self.plugin.commands[0][1]['DEEPLOY_OPERATION']['predecessor']
    self.assertEqual(proof, {'pointer': self.pointer, 'operation': self.prior, 'node_addr': 'A'})
    self.assertNotIn('plan_cid', proof['pointer'])  # Relaying a new field would invalidate the historical signature.

  def test_later_start_can_attach_discovered_relink(self):
    """Keep the reviewed proof stable as old-worker compatibility appears.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Resends carry identical reviewed evidence and a stable old-worker time.

    Examples
    --------
    >>> case.test_later_start_can_attach_discovered_relink()  # doctest: +SKIP
    """
    self.operation.update(nodes=['B'], instances={'B': [('RUNNER', 'worker')]}, replacement_licenses={'B': [7, OWNER.lower()]})
    self.plugin.bc.get_network_data = lambda _network: {}

    def locate(_network, _slots, _targets, _published, result, *, deadline):
      result['B'] = {'node_addr': 'A', 'relink': {'tx_hash': TX, 'publication_block': 6}}

    reviewed = dict(pointer=self.pointer, operation=self.prior,
                    reviewed_target_v1=dict(node_addr='B', license_id=7, license_owner=OWNER.lower()))
    with (patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'),
          patch.object(evidence, '_discover_relinks', side_effect=locate)):
      self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})
      first = self.plugin.commands[0][1]
      self.assertEqual(first['DEEPLOY_OPERATION']['predecessor'], reviewed)  # No guessed slot in the initial proof.
      self.assertNotIn('TIME', first)
      self.plugin._stateless_relink_lookup._inflight[1].result(timeout=2)
      for _ in range(2):
        self.plugin.now += 10
        self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})
    second, third = [command for _, command in self.plugin.commands[1:]]
    self.assertEqual(second['DEEPLOY_OPERATION']['predecessor'],
                     dict(reviewed, node_addr='A', relink=dict(tx_hash=TX, publication_block=6)))
    self.assertEqual(second['TIME'], third['TIME'])  # An old Core must consume the same locator scope on retry.

  def test_reviewed_evidence_survives_synchronous_archive_failure(self):
    """Relay reviewed history even if the optional archive cannot be initialized.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The authorized destination receives the signed pointer and operation.

    Examples
    --------
    >>> case.test_reviewed_evidence_survives_synchronous_archive_failure()  # doctest: +SKIP
    """
    self.operation.update(nodes=['B'], instances={'B': [('RUNNER', 'worker')]}, replacement_licenses={'B': [7, OWNER.lower()]})
    self.plugin.bc.get_network_data = lambda _network: {}  # Only the optional lookup may fail.
    with (patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'),
          patch.object(evidence.StatelessRelinkLookup, '_locations', side_effect=PermissionError)):
      self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})
    proof = self.plugin.commands[0][1]['DEEPLOY_OPERATION']['predecessor']
    self.assertEqual(proof, dict(pointer=self.pointer, operation=self.prior,
                                 reviewed_target_v1=dict(node_addr='B', license_id=7, license_owner=OWNER.lower())))

  def test_archive_recovery_in_same_process_after_three_failures(self):
    self.operation.update(nodes=['B'], instances={'B': [('RUNNER', 'worker')]}, replacement_licenses={'B': [7, OWNER.lower()]},
                          deadline=1000)
    self.plugin.bc.get_network_data = lambda _network: {}
    def recovered(_network, _slots, _targets, _published, result, *, deadline):
      result['B'] = {'node_addr': 'A', 'relink': {'tx_hash': TX, 'publication_block': 6}}

    def send():
      self.plugin._send_operation_commands(self.operation, {'B': _config(2)}, 'deploy', 'start', {})

    with (patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'),
          patch.object(evidence.time, 'monotonic', side_effect=lambda: self.plugin.now),
          patch.object(evidence, '_discover_relinks', side_effect=[OSError(), OSError(), OSError()]) as locator):
      for _ in range(3):
        send()
        self.plugin._stateless_relink_lookup._inflight[1].result(timeout=2)
        self.plugin.now += 10
        send()  # Collect the failure but do not spend a new lookup before cooldown.
        self.plugin.now += 120
      self.assertEqual(locator.call_count, 3)
    with (patch('extensions.business.deeploy.deployment_operations.check_replacement_placement'),
          patch.object(evidence.time, 'monotonic', side_effect=lambda: self.plugin.now),
          patch.object(evidence, '_discover_relinks', side_effect=recovered) as locator):
      send()
      self.plugin._stateless_relink_lookup._inflight[1].result(timeout=2)
      self.plugin.now += 10
      send()
      self.assertEqual(locator.call_count, 1)
    self.assertEqual(self.plugin.commands[-1][1]['DEEPLOY_OPERATION']['predecessor']['node_addr'], 'A')

  def terminal(self):
    # The original v1 writer signed STOP phase intent before it sent any worker command.
    self.plugin._save_operation(self.operation, 'stopping_failed_rollout', 'Cleaning up the failed rollout.')
    self.plugin.now += 10
    self.operation.update(outcome='failed', recovery='blocked', blocked_phase='stopping_failed_rollout',
                          unconfirmed_nodes=['A', 'B'], dispatched_nodes=['A'],
                          error={'code': BLOCKED_OPERATION_ENDED}, abandoned_deploy_revocation_pending=True)
    return copy.deepcopy(self.plugin._save_operation(self.operation, 'completed', 'Terminal rollout.'))

  def test_late_query_uses_original_terminal_signature_and_exact_dispatch(self):
    original = self.terminal()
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

  def test_late_query_after_ring_wrap_requires_original_signed_events(self):
    original = self.terminal()
    for index in range(8):
      self.plugin.now += 1
      self.plugin._save_operation(self.operation, message=f'Late bookkeeping update {index}.')
    self.assertEqual(self.operation['sequence'], original['sequence'] + 8)
    self.plugin._query_stateless_abort(self.operation, ['A'])
    self.assertEqual(self.plugin.commands[0][1]['DEEPLOY_OPERATION']['terminal_operation'], self.operation)
    self.plugin.commands.clear()
    self.plugin.now += 60
    self.operation['events'] = self.operation['events'][1:]  # Simulate a retained snapshot missing the original STOP phase.
    self.plugin._save_operation(self.operation)
    self.plugin._query_stateless_abort(self.operation, ['A'])
    self.assertEqual(self.plugin.commands, [])

  def test_fresh_whole_job_delete_sends_exact_abandoned_stop_after_query(self):
    self.operation['operation_id'] = self.plugin.operation()['operation_id']
    source = self.terminal()
    deletion = dict(job_id=1, coordinator='oracle', operation_id='delete-attempt', deadline=1000)
    _, binding = handoff_retirement(source)
    plan = {'handoff_sources': {'A': [binding]}}
    self.assertEqual(_DeploymentMutationsMixin._stop_handoff_attempts(self.plugin, deletion, plan), {'A'})
    metadata = [payload['DEEPLOY_OPERATION'] for _, payload in self.plugin.commands]
    self.assertEqual([row['action'] for row in metadata], [QUERY_STATELESS_ABORT, 'stop'])
    self.assertEqual((metadata[1]['operation_id'], metadata[1]['attempt'], metadata[1]['revision'], metadata[1]['job_id']),
                     (source['operation_id'], 'deploy', source['target_revision'], 1))
    self.plugin.report(source, 'A', 'stopped')['revision'] = source['target_revision']
    self.assertEqual(_DeploymentMutationsMixin._stop_handoff_attempts(self.plugin, deletion, plan), set())
    self.assertEqual(len(self.plugin.commands), 2)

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
      log = self.log('UnlinkNode(address,uint256,address)', OLD, 3)
      requested = params[0]['topics']
      # Apply positional JSON-RPC matching to the installed ND ABI's indexed owner then license ID.
      value = [log] if all(topic is None or topic == log['topics'][index] for index, topic in enumerate(requested)) else []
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
        evidence._discover_relinks(network, {OLD: 'old-slot'}, {NEW: ('new-slot', (7, OWNER.lower()))}, 12.5, result,
                                   deadline=time.monotonic() + 2)
      if competing_transfer:
        self.assertEqual(result, {})
      else:
        self.assertEqual(result, {'new-slot': {'node_addr': 'old-slot', 'relink': {'tx_hash': TX, 'publication_block': 6}}})
      self.assertEqual(len(rpc.log_queries), 1)
      self.assertEqual(rpc.log_queries[0]['fromBlock'], rpc.log_queries[0]['toBlock'])


if __name__ == '__main__':
  unittest.main()
