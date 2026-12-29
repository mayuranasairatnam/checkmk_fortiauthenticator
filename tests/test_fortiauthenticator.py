"""
Offline tests for FortiAuthenticator.

Input:
    The plug-in sources and simulated dependencies used by the test cases.

Output:
    Offline test cases available to unittest discovery and direct execution.
"""
import importlib.machinery
import importlib.util
import io
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
FAMILY = ROOT / 'cmk_addons_plugins' / 'fortiauthenticator'
AGENT = FAMILY / 'libexec' / 'agent_fortiauthenticator'


def load(name, path):
    """
    Load a Python module or extensionless special agent from its source path.

    Input:
        A module name and path to a Python source file or agent executable.

    Output:
        The loaded module.
    """
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


agent = load('agent', AGENT)


class FortiAuthenticatorTests(unittest.TestCase):
    """
    Exercise API collection and check behavior offline.

    Input:
        The test method selected by the unittest runner.

    Output:
        A FortiAuthenticatorTests instance for the selected test.
    """

    def test_paginated_collection(self):
        """
        Collect certificates across pages and advance the offset by the returned row count.

        Input:
            Two pages of user certificate records.

        Output:
            The collector combines both pages and advances the offset correctly.
        """
        api = object.__new__(agent.FortiAuthenticatorAPI)
        api.get = unittest.mock.Mock(side_effect=[
            {'objects': [{'id': 1}], 'meta': {'next': '/next'}},
            {'objects': [{'id': 2}], 'meta': {'next': None}},
        ])
        self.assertEqual(api.get_all('usercerts'), [{'id': 1}, {'id': 2}])
        self.assertEqual(api.get.call_args_list[1].args[1]['offset'], 1)

    def test_entry_count(self):
        """
        Prefer the API total count and fall back to the number of returned objects.

        Input:
            Responses with and without a reported total.

        Output:
            The count uses the API total or falls back to the returned rows.
        """
        self.assertEqual(agent._entry_count({'meta': {'total_count': 25}, 'objects': []}), 25)
        self.assertEqual(agent._entry_count({'objects': [{}, {}]}), 2)

    def test_password_store_reference(self):
        """
        Verify that the agent resolves the API key from Checkmk's password store.

        Input:
            A simulated password reference and a fake REST client.

        Output:
            Assertions verify the lookup and the key passed to the client.
        """
        lookup = Mock(return_value='test-key')
        store = types.ModuleType('cmk.utils.password_store')
        store.lookup = lookup
        with (
            patch.dict(sys.modules, {'cmk.utils.password_store': store}),
            patch.object(agent, 'FortiAuthenticatorAPI') as api,
            patch('sys.stdout', io.StringIO()) as output,
        ):
            api.return_value.get.return_value = {'meta': {'total_count': 0}}
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password-id',
                                         'fac:/tmp/password-store', '--sections', 'radiusclients']), 0)
        lookup.assert_called_once_with(Path('/tmp/password-store'), 'fac')
        self.assertEqual(api.call_args.args[0].password, 'test-key')
        self.assertNotIn('test-key', output.getvalue())

    def test_radius_collection_emits_only_count(self):
        """
        Verify that the RADIUS section exports only the client count.

        Input:
            A RADIUS response with client records and a total.

        Output:
            Only the client count appears in the agent section.
        """
        api = unittest.mock.Mock()
        api.get.return_value = {'meta': {'total_count': 123}, 'objects': [{'secret': 'hidden'}]}
        output = io.StringIO()
        with patch.object(agent, 'FortiAuthenticatorAPI', return_value=api), patch('sys.stdout', output):
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password', 'key',
                                         '--sections', 'radiusclients']), 0)
        self.assertEqual(output.getvalue(), '<<<fortiauthenticator_radiusclients:sep(0)>>>\n{"count": 123}\n')
        api.get.assert_called_once_with('radiusclients', {'limit': 1, 'offset': 0})

    def test_radius_collection_rejects_missing_count(self):
        """
        Reject a RADIUS response that omits the required client count.

        Input:
            A RADIUS response without a total.

        Output:
            The collector rejects the incomplete response.
        """
        api = unittest.mock.Mock()
        api.get.return_value = {'objects': []}
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(agent, 'FortiAuthenticatorAPI', return_value=api), \
                patch('sys.stdout', output), patch('sys.stderr', errors):
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password', 'key',
                                         '--sections', 'radiusclients']), 1)
        self.assertEqual(output.getvalue(), '')
        self.assertIn('no count metadata', errors.getvalue())

    def test_tacacs_collection_uses_total_count(self):
        """
        Use the reported TACACS+ total even when only one page is available.

        Input:
            A partial TACACS+ page with a reported total.

        Output:
            The count reflects the full inventory.
        """
        api = unittest.mock.Mock()
        api.get.return_value = {'meta': {'total_count': 123}, 'objects': [{'secret': 'hidden'}]}
        output = io.StringIO()
        with patch.object(agent, 'FortiAuthenticatorAPI', return_value=api), patch('sys.stdout', output):
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password', 'key',
                                         '--sections', 'tacacsclients']), 0)
        self.assertEqual(output.getvalue(), '<<<fortiauthenticator_tacacsclients:sep(0)>>>\n{"count": 123}\n')
        api.get.assert_called_once_with('tacplusclients', {'limit': 1, 'offset': 0})
        api.get.return_value = {'objects': []}
        with patch.object(agent, 'FortiAuthenticatorAPI', return_value=api), \
                patch('sys.stdout', io.StringIO()) as stdout, patch('sys.stderr', io.StringIO()):
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password', 'key',
                                         '--sections', 'tacacsclients']), 1)
        self.assertEqual(stdout.getvalue(), '')

    def check_api(self):
        """
        Provide a temporary Checkmk API double for discovery and check functions.

        Input:
            None.

        Output:
            A temporary patch providing Checkmk service and host label doubles.

        """
        v2 = types.ModuleType('cmk.agent_based.v2')
        v2.HostLabel = lambda key, value: (key, value)
        v2.AgentSection = v2.CheckPlugin = lambda **kwargs: kwargs
        v2.Service = lambda **kwargs: ('service', kwargs)
        v2.Result = lambda **kwargs: ('result', kwargs)
        v2.Metric = lambda name, value, **kwargs: ('metric', name, value, kwargs)
        v2.State = types.SimpleNamespace(OK='OK', UNKNOWN='UNKNOWN')
        v2.check_levels = lambda value, **kwargs: iter([('level', value, kwargs)])
        v2.render = types.SimpleNamespace(percent=str, bytes=str)
        for name in ('CheckResult', 'DiscoveryResult', 'StringTable'):
            setattr(v2, name, object)
        return patch.dict(sys.modules, {'cmk': types.ModuleType('cmk'),
                                      'cmk.agent_based': types.ModuleType('cmk.agent_based'),
                                      'cmk.agent_based.v2': v2})

    def test_service_names(self):
        """
        Verify the service prefix and removal of separate token capacity services.

        Input:
            None.

        Output:
            None. Checks fixed names and names rendered with discovery items.

        """
        with self.check_api(), patch.object(sys, 'path', [str(ROOT), *sys.path]):
            from cmk_addons_plugins.fortiauthenticator.agent_based import (
                fortiauthenticator_authentication,
                fortiauthenticator_certificate,
                fortiauthenticator_system,
            )

        names = []
        for module in (fortiauthenticator_authentication, fortiauthenticator_certificate, fortiauthenticator_system):
            for key, plugin in vars(module).items():
                if not key.startswith('check_plugin_'):
                    continue
                template = plugin['service_name']
                if template == '%s':
                    service = next(plugin['discovery_function']({'firmware': 'FACVM v8.0.5'}))
                    names.append(template % service[1]['item'])
                else:
                    names.append(template % 'example' if '%s' in template else template)
        self.assertEqual(len(set(names)), 10)
        self.assertFalse(any('License Capacity' in name for name in names))
        for name in names:
            self.assertTrue(name.startswith('FortiAuthenticator '), name)
            self.assertEqual(name.count('FortiAuthenticator '), 1, name)

    def test_certificate_filters(self):
        """
        Select active certificates independently of their expiry.

        Input:
            An expired active certificate and matching subject and ID patterns.

        Output:
            The certificate remains discoverable unless explicitly excluded.
        """
        with self.check_api():
            certs = load('certs', FAMILY / 'agent_based/fortiauthenticator_certificate.py')
        data = certs.parse_fortiauthenticator_certs([['[{"id":7,"subject":"CN=lab","status":"active","expiry":"2001-01-01"}]']])
        params = {'include_subject': ['CN=l*']}
        self.assertEqual(next(certs.discover_fortiauthenticator_certs(params, data))[1]['item'], '7')
        params['exclude_cert_id'] = ['7']
        self.assertEqual(list(certs.discover_fortiauthenticator_certs(params, data)), [])

    def test_widget_hostname(self):
        """
        Verify optional bearer authentication, hostname fallback and failure isolation.

        Input:
            None.

        Output:
            None. Asserts prepared request headers, emitted data and request counts.

        """
        store = types.ModuleType('cmk.utils.password_store')
        store.lookup = Mock(return_value='widget-secret')
        args = ['--address', 'host', '--user', 'user', '--password', 'key', '--sections', 'systeminfo',
                '--widget-token-id', 'widget:/tmp/store']
        widget = Mock(status_code=200)
        widget.json.return_value = {'data': [{'lang_key': 'hostname', 'value': ' CH-FAC-001 '}]}
        for data, response, expected in (
            ({'sn': 'local'}, widget, 'CH-FAC-001'),
            ({'sn': 'local'}, Mock(status_code=401), None),
            ({'sn': 'local'}, TimeoutError(), None),
            ({'sn': 'local', 'hostname': 'existing'}, None, 'existing'),
        ):
            primary = Mock(ok=True)
            primary.json.return_value = data
            with (
                patch.dict(sys.modules, {'cmk.utils.password_store': store}),
                patch.object(agent.requests.Session, 'send', side_effect=[primary, response]) as send,
                patch('sys.stdout', io.StringIO()) as output,
            ):
                self.assertEqual(agent.main(args), 0)
            self.assertEqual(send.call_count, 1 if response is None else 2)
            self.assertTrue(send.call_args_list[0].args[0].headers['Authorization'].startswith('Basic '))
            if response is not None:
                request = send.call_args.args[0]
                self.assertEqual(request.url, 'https://host/api/v1/fabric/widget/sysinfo?visualization_type=key-value-pair')
                self.assertEqual(request.headers['Authorization'], 'Bearer widget-secret')
                self.assertFalse(send.call_args.kwargs['allow_redirects'])
            payload = agent.json.loads(output.getvalue().splitlines()[1])
            self.assertEqual(payload.get('hostname'), expected)
            self.assertEqual(payload['sn'], 'local')
            self.assertNotIn('widget-secret', output.getvalue())

    def test_system_summary(self):
        """
        Verify summary discovery, HA serial numbers and optional hostname output.

        Input:
            None.

        Output:
            None. Asserts the service name, summary, details and states.

        """
        with self.check_api(), patch.object(sys, 'path', [str(ROOT), *sys.path]):
            from cmk_addons_plugins.fortiauthenticator.agent_based import fortiauthenticator_system as system

        plugin = system.check_plugin_fortiauthenticator_summary
        self.assertEqual(plugin['service_name'], 'FortiAuthenticator System Summary')
        discover = plugin['discovery_function']
        check = plugin['check_function']
        data = dict(hostname='CH-FAC-001', firmware='FACVM v8.0.5', sn='local', ha_mode='standalone')
        self.assertEqual(list(discover({})), [])
        self.assertEqual(list(discover(data)), [('service', {})])
        result = next(check(data))[1]
        self.assertEqual(result['state'], system.State.OK)
        self.assertEqual(result['summary'], 'Hostname: CH-FAC-001, Platform Model: FAC-VM, SN: local, HA: Stand Alone')
        del data['hostname']
        del data['ha_mode']
        data.update(ha_sn='peer', model='FAC-400F')
        result = next(check(data))[1]
        self.assertNotIn('Hostname:', result['details'])
        self.assertEqual(result['summary'], 'Platform Model: FAC-400F, SN: local, HA: Active-Passive, HA SN: peer')
        self.assertIn('HA peer serial number: peer', result['details'])
        self.assertIn('HA: Active-Active', next(check(dict(data, ha_mode='a-a')))[1]['summary'])
        self.assertTrue(next(check({'sn': 'local'}))[1]['summary'].endswith('HA: unavailable'))
        self.assertEqual(next(check({'cpu': 10, 'ha_sn': 'unknown'}))[1]['state'], system.State.UNKNOWN)

    def test_systeminfo_services(self):
        """
        Verify host labels, System Version, individual token and user inventory and resource services.

        Input:
            None.

        Output:
            None. Checks normalized model and deployment, reported or peer-derived HA labels, discovery and resources.

        """
        data = {
            'cpu': '12%', 'memory_usage_detail': {'total': '400 KB', 'used': '100 KB'},
            'disk_usage_detail': [1000, 600],
            'firmware': 'FACVM v8.0.5, build0235 (GA)', 'sn': 'primary', 'ha_sn': 'secondary',
            'users_usage_detail': {'used': 80, 'max': 100},
            'groups_usage_detail': [10, 0], 'fsso_usage_detail': {'used': 4},
            'ssoma_usage_detail': {'used': 3, 'maximum': 10},
            'ftk_usage_detail': {'used': 1, 'populated': 2},
        }
        with patch.object(agent, 'FortiAuthenticatorAPI') as api, patch('sys.stdout', io.StringIO()) as output:
            api.return_value.get.return_value = {'objects': [data]}
            self.assertEqual(agent.main(['--address', 'host', '--user', 'user', '--password', 'key',
                                         '--sections', 'systeminfo']), 0)
        header, payload = output.getvalue().splitlines()
        self.assertEqual(header, '<<<fortiauthenticator_license:sep(0)>>>')
        with self.check_api(), patch.object(sys, 'path', [str(ROOT), *sys.path]):
            from cmk_addons_plugins.fortiauthenticator.agent_based import (
                fortiauthenticator_system as system,
            )
        section = system.parse_fortiauthenticator_license([[payload]])
        self.assertEqual(section, data)
        labels = system.agent_section_fortiauthenticator_license['host_label_function']
        for firmware, model, deployment in (
            ('FACVM v8.0.5', 'FAC-VM', 'virtual'),
            ('FAC-VM64 v8.0.5', 'FAC-VM', 'virtual'),
            ('fac400f v8.0.5', 'FAC-400F', 'hardware'),
            ('FAC-1000F v8.0.5', 'FAC-1000F', 'hardware'),
            ('v8.0.5', None, None),
            ('FAC-UNKNOWN v8.0.5', None, None),
        ):
            host_labels = dict(labels({'firmware': firmware}))
            self.assertEqual(host_labels.get('fortinet/model'), model)
            self.assertEqual(host_labels.get('fortinet/deployment'), deployment)
            self.assertEqual(host_labels['fortinet/version'], '8.0.5')
        for fields, expected in (
            (section, 'active-passive'),
            ({'sn': 'local'}, None),
            ({'sn': 'local', 'ha_sn': ''}, None),
            ({'sn': 'local', 'ha_sn': 'unknown'}, None),
            ({'sn': 'local', 'ha_mode': 'Stand Alone'}, 'standalone'),
            (dict(section, ha_mode='a-p'), 'active-passive'),
            (dict(section, ha_mode='active-active'), 'active-active'),
            ({}, None),
        ):
            self.assertEqual(dict(labels(fields)).get('fortinet/ha_mode'), expected)

        def items(discover):
            """
            Return the service items discovered from the parsed system section.

            Input:
                The discovery function and parsed section.

            Output:
                The discovered service items.
            """
            return [service[1]['item'] for service in discover(section)]
        self.assertEqual(items(system.discover_fortiauthenticator_info), ['FortiAuthenticator System Version'])
        self.assertEqual(list(system.discover_fortiauthenticator_info({'ha_sn': 'peer', 'sn': 'local'})), [])
        firmware = next(system.check_fortiauthenticator_info('FortiAuthenticator System Version', section))[1]
        self.assertEqual(firmware['summary'], data['firmware'])
        inventory = system.check_plugin_fortiauthenticator_userinventory
        self.assertEqual(inventory['service_name'], 'FortiAuthenticator User Inventory %s')
        categories = items(inventory['discovery_function'])
        self.assertEqual(categories, ['FortiToken Hardware', 'Users', 'Groups', 'FSSO', 'FortiClient SSO Mobility Agent'])
        self.assertEqual(list(inventory['discovery_function']({})), [])
        check = system.check_fortiauthenticator_userinventory
        params = system.DEFAULT_UTILIZATION_PARAMS
        for resource, expected in [('cpu', 12), ('memory', 25), ('disk', 60)]:
            plugin = getattr(system, f'check_plugin_fortiauthenticator_{resource}')
            self.assertEqual(plugin['sections'], ['fortiauthenticator_license'])
            self.assertEqual(len(list(plugin['discovery_function'](section))), 1)
            results = list(plugin['check_function'](params, section))
            self.assertEqual(results[0][1], expected)
        results = [row for item in categories for row in check(item, params, section)]
        self.assertIn(('metric', 'fac_fsso_used', 4, {}), results)
        self.assertEqual([row[1] for row in results if row[0] == 'level'], [50, 80, 0, 30])
        self.assertEqual(next(check('Users', params, {}))[1]['state'], system.State.UNKNOWN)

    def test_capacity_perfometers(self):
        """
        Verify the RADIUS and inventory percentage displays against their metric registrations.

        Input:
            None.

        Output:
            None. Checks segment names, units and the closed zero to 100 percent range.

        """
        metrics = Mock()
        displays = Mock()
        metrics.Unit = call.Unit
        metrics.Metric = dict
        displays.Perfometer = dict
        displays.Closed = call.Closed
        displays.FocusRange = call.FocusRange
        with patch.dict(sys.modules, {
            'cmk.graphing.v1': Mock(),
            'cmk.graphing.v1.metrics': metrics,
            'cmk.graphing.v1.perfometers': displays,
        }):
            graphing = load('fac_graphing', FAMILY / 'graphing' / 'fortiauthenticator.py')

        names = ['fac_radius_clients_utilization']
        names.extend(f'fac_{key}_used_percent' for key in ('users', 'groups', 'fsso', 'ssoma', 'ftk', 'ftm'))
        for name in names:
            with self.subTest(metric=name):
                metric = getattr(graphing, 'metric_' + name)
                display = getattr(graphing, 'perfometer_' + name)
                self.assertIs(metric['unit'], graphing.UNIT_PERCENTAGE)
                self.assertEqual(display['name'], name)
                self.assertEqual(display['segments'], [metric['name']])
                self.assertEqual(display['focus_range'], call.FocusRange(call.Closed(0), call.Closed(100)))

    def test_token_inventory(self):
        """
        Verify that full mobile tokens do not affect the hardware token service.

        Input:
            None.

        Output:
            None. Checks discovery, free counts and thresholds for positive capacities only.

        """
        with self.check_api(), patch.object(sys, 'path', [str(ROOT), *sys.path]):
            from cmk_addons_plugins.fortiauthenticator.agent_based import fortiauthenticator_system as system

        data = {'ftk_usage_detail': {'used': 0, 'populated': 0},
                'ftm_usage_detail': {'used': 2, 'populated': 2}}
        items = [row[1]['item'] for row in system.discover_fortiauthenticator_userinventory(data)]
        self.assertEqual(items, ['FortiToken Hardware', 'FortiToken Mobile'])
        check = system.check_fortiauthenticator_userinventory
        hardware = list(check(items[0], system.DEFAULT_UTILIZATION_PARAMS, data))
        self.assertFalse(any(r[0] == 'level' for r in hardware))
        self.assertEqual({r[1]: r[2] for r in hardware if r[0] == 'metric'}, {'fac_ftk_used': 0, 'fac_ftk_free': 0})
        rows = list(check(items[1], system.DEFAULT_UTILIZATION_PARAMS, data))
        self.assertEqual({r[1]: r[2] for r in rows if r[0] == 'metric'}, {'fac_ftm_used': 2, 'fac_ftm_free': 0})
        levels = [r for r in rows if r[0] == 'level']
        self.assertEqual([r[1] for r in levels], [100])
        self.assertEqual(levels[0][2]['metric_name'], 'fac_ftm_used_percent')
        self.assertEqual(levels[0][2]['label'], 'FortiToken Mobile (2 of 2, 0 free)')
        rows = list(check('FortiToken Mobile', system.DEFAULT_UTILIZATION_PARAMS, {'ftm_usage_detail': {'used': 3}}))
        self.assertEqual([r[1] for r in rows if r[0] == 'metric'], ['fac_ftm_used'])

    def test_inventory_metrics(self):
        """
        Verify independent inventory thresholds and metrics across separate services.

        Input:
            None.

        Output:
            None. Asserts four usage counts, distinct percentage metrics and configured levels.

        """
        with self.check_api(), patch.object(sys, 'path', [str(ROOT), *sys.path]):
            from cmk_addons_plugins.fortiauthenticator.agent_based import fortiauthenticator_system as system

        data = {'users_usage_detail': [100, 11], 'groups_usage_detail': [20, 2],
                'fsso_usage_detail': [100, 0], 'ssoma_usage_detail': [5, 0]}
        params = {'levels': ('fixed', (10.0, 11.0))}
        rows = [row for service in system.discover_fortiauthenticator_userinventory(data)
                for row in system.check_fortiauthenticator_userinventory(service[1]['item'], params, data)]
        levels = [row for row in rows if row[0] == 'level']
        self.assertEqual([row[1] for row in levels], [11, 10, 0, 0])
        self.assertEqual([row[2]['label'] for row in levels], [
            'Users (11 of 100)', 'Groups (2 of 20)', 'FSSO (0 of 100)', 'FortiClient SSO Mobility Agent (0 of 5)'])
        self.assertTrue(all(row[2]['levels_upper'] == params['levels'] for row in levels))
        counts = {row[1]: row[2] for row in rows if row[0] == 'metric'}
        self.assertEqual(counts, {'fac_users_used': 11, 'fac_groups_used': 2, 'fac_fsso_used': 0, 'fac_ssoma_used': 0})
        self.assertEqual({row[2]['metric_name'] for row in levels}, {name + '_percent' for name in counts})

    def test_authentication_checks_and_missing_capacity(self):
        """
        Check client utilization and the state reported when capacity is unavailable.

        Input:
            Client counts with valid and missing license capacities.

        Output:
            The checks distinguish utilization from unavailable capacity.
        """
        with self.check_api():
            auth = load('authentication', FAMILY / 'agent_based/fortiauthenticator_authentication.py')
        mac_parser = auth.agent_section_fortiauthenticator_macdevices['parse_function']
        self.assertEqual(mac_parser([['{"count": 4}']]), 4)
        result = list(auth.check_fortiauthenticator_macdevices(
            {'levels': ('fixed', (80, 90))}, 4, {'users_usage_detail': {'max': 1}}))
        self.assertEqual(result[0][1], 80)
        self.assertIn('4 of 5', result[1][1]['summary'])
        missing = list(auth.check_fortiauthenticator_macdevices({'levels': None}, 4, None))
        self.assertEqual(missing[0][1]['state'], 'OK')
        self.assertEqual(auth.agent_section_fortiauthenticator_radiusclients['parse_function']([['{"count": 0}']]), 0)
        self.assertIsNone(auth.agent_section_fortiauthenticator_radiusclients['parse_function']([['{"count": true}']]))
        self.assertEqual(len(list(auth.discover_fortiauthenticator_radiusclients(0, None))), 1)
        result = list(auth.check_fortiauthenticator_radiusclients(
            {'levels': ('fixed', (80, 90))}, 80, {'users_usage_detail': {'max': 300}}))
        self.assertEqual(result[0][1], 80)
        self.assertIn('80 of 100', result[1][1]['summary'])
        missing = list(auth.check_fortiauthenticator_radiusclients({'levels': None}, 2, None))
        self.assertEqual(missing[0][1]['state'], 'UNKNOWN')
        self.assertEqual(auth.agent_section_fortiauthenticator_tacacsclients['parse_function']([['{"count": 0}']]), 0)
        self.assertIsNone(auth.agent_section_fortiauthenticator_tacacsclients['parse_function']([['{"count": true}']]))
        result = list(auth.check_fortiauthenticator_tacacsclients(
            {'levels': ('fixed', (80, 90))}, 80, {'users_usage_detail': {'max': 302}}))
        self.assertEqual(result[0][1], 80)
        self.assertIn('80 of 100', result[1][1]['summary'])
        self.assertEqual(result[2][1], 'fac_license_used')
        missing = list(auth.check_fortiauthenticator_tacacsclients({'levels': None}, 2, None))
        self.assertEqual(missing[0][1]['state'], 'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
