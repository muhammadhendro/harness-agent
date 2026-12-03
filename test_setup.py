import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
import setup as s
import yaml
class TestSetup(unittest.TestCase):
    def test_new_hermes_profile_uses_only_project_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / 'config.yaml').write_text('model: root-model\n', encoding='utf-8')
            role = s.SUPERVISOR
            s.profile(home, 'demo', role, create=True)
            profile = home / 'profiles' / s.profile_id('demo', role)
            settings = yaml.safe_load((profile / 'config.yaml').read_text(encoding='utf-8'))
            server = settings['mcp_servers']['ledger']
            self.assertEqual(server['args'][0], '-E')
            self.assertIn('--metadata-only', server['args'])
            self.assertEqual(server['tools']['include'], list(s.SUPERVISOR_TOOLS))
            self.assertEqual(settings['platform_toolsets']['cli'], ['mcp-ledger'])
            self.assertNotIn('model', settings)
            self.assertTrue((profile / '.no-bundled-skills').is_file())

    def test_profiles_preserve_provider(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            role = 'pentest-validator'
            profile = home / 'profiles' / s.profile_id('demo', role)
            profile.mkdir(parents=True)
            cfg = profile / 'config.yaml'
            cfg.write_text('model: custom-model\nprovider: custom-provider\n', encoding='utf-8')
            s.profile(home, 'demo', role)
            settings = yaml.safe_load(cfg.read_text(encoding='utf-8'))
            self.assertEqual(settings['model'], 'custom-model')
            self.assertEqual(settings['provider'], 'custom-provider')
            self.assertEqual(settings['mcp_servers'], {})
            self.assertEqual(settings['platform_toolsets']['cli'], [])
            self.assertFalse(settings['memory']['memory_enabled'])
            self.assertEqual(json.loads((profile / 'harness-review.json').read_text()), {
                'project': 'demo', 'role': role,
            })
            self.assertTrue(list(profile.glob('config.yaml.bak-*')))
            self.assertNotEqual(s.profile_id('demo', role), s.profile_id('demo2', role))

    def test_opencode_formats(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(s, 'ROOT', Path(directory)):
            for major in (1, 2):
                with self.subTest(major=major):
                    project = 'demo' + str(major)
                    s.opencode(project, major)
                    base = Path(directory) / 'projects' / project / 'review-workspace'
                    settings = json.loads((base / 'opencode.json').read_text(encoding='utf-8'))
                    self.assertEqual(settings['default_agent'], 'pentest-supervisor')
                    mcp = settings['mcp'] if major == 1 else settings['mcp']['servers']
                    self.assertEqual(mcp['ledger']['command'][-2:], ['--project', project])
                    self.assertIn('--metadata-only', mcp['ledger']['command'])
                    if major == 2:
                        self.assertFalse(mcp['ledger']['codemode'])
                    agents = base / '.opencode' / 'agents'
                    self.assertEqual({entry.stem for entry in agents.glob('*.md')},
                                     {s.SUPERVISOR, *s.SPECIALIST_PROFILES, *s.PACKET_REVIEWERS})
                    critic = (agents / 'pentest-critic.md').read_text(encoding='utf-8')
                    front = yaml.safe_load(critic.split('---', 2)[1])
                    self.assertEqual(front['mode'], 'primary')
                    self.assertEqual({key: value for key, value in front.items()
                                      if key in ('permission', 'permissions')}, s.permissions(major))
                    supervisor = (agents / 'pentest-supervisor.md').read_text(encoding='utf-8')
                    supervisor_front = yaml.safe_load(supervisor.split('---', 2)[1])
                    expected = {'pentest-web-recon', 'pentest-web-js', 'pentest-mobile', 'pentest-infra', 'pentest-code'}
                    if major == 1:
                        allowed = {name for name, effect in supervisor_front['permission']['task'].items()
                                   if effect == 'allow'}
                    else:
                        allowed = {rule['resource'] for rule in supervisor_front['permissions']
                                   if rule['action'] == 'subagent' and rule['effect'] == 'allow'}
                    self.assertEqual(allowed, expected)
                    api = (agents / 'pentest-api.md').read_text(encoding='utf-8')
                    api_front = yaml.safe_load(api.split('---', 2)[1])
                    self.assertEqual(api_front['mode'], 'primary')
                    permission_key = 'permission' if major == 1 else 'permissions'
                    self.assertEqual(api_front[permission_key], s.permissions(major)[permission_key])
