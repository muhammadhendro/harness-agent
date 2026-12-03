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
            server = settings['mcp_servers']['workflow']
            self.assertEqual(server['args'][server['args'].index('--role') + 1], role)
            self.assertIn('agent_mcp.py', ' '.join(server['args']))
            self.assertEqual(server['tools']['include'], list(s.WORKFLOW_TOOLS))
            self.assertIn('claim_packet', server['tools']['include'])
            self.assertNotIn('approve', ' '.join(server['tools']['include']))
            self.assertEqual(settings['platform_toolsets']['cli'], [])
            self.assertFalse(settings['memory']['memory_enabled'])
            self.assertEqual(json.loads((profile / 'harness-review.json').read_text()), {
                'project': 'demo', 'role': role,
            })
            self.assertTrue(list(profile.glob('config.yaml.bak-*')))
            self.assertNotEqual(s.profile_id('demo', role), s.profile_id('demo2', role))

    def test_reviewer_profile_gets_its_guides(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            s.profile(home, 'demo', 'pentest-validator', create=True)
            profile = home / 'profiles' / s.profile_id('demo', 'pentest-validator')
            skills = {path.parent.name for path in (profile / 'skills').glob('*/SKILL.md')}
            self.assertEqual(skills, {'evidence-check', 'independent-review', 'web-review'})
            document = (profile / 'skills' / 'independent-review' / 'SKILL.md').read_text(encoding='utf-8')
            self.assertTrue(document.startswith('---\nname: independent-review\n'))
            self.assertIn('validated, rejected or needs_evidence', document)

    def test_every_role_has_at_least_one_guide(self):
        for role in s.ROLES:
            with self.subTest(role=role):
                names = s.guide_names(role, 'web')
                self.assertTrue(names, role)
                for name in names:
                    self.assertIn(name, s.GUIDES)
                    self.assertTrue(s.skill_document(name, role).startswith('---\nname: ' + name))

    def test_live_mode_adds_the_greybox_guide(self):
        self.assertIn('greybox-live', s.guide_names('pentest-web-js', 'web', live=True))
        self.assertNotIn('greybox-live', s.guide_names('pentest-validator', 'web', live=True))
        self.assertNotIn('greybox-live', s.guide_names('pentest-web-js', 'web', live=False))

    def test_domain_kind_selects_only_its_guide(self):
        for role, kind, expected in (('pentest-mobile', 'mobile', 'mobile-review'),
                                     ('pentest-infra', 'infra', 'infra-review'),
                                     ('pentest-code', 'code', 'code-review'),
                                     ('pentest-validator', 'api', 'api-review')):
            with self.subTest(role=role):
                names = s.guide_names(role, kind)
                self.assertIn(expected, names)
                self.assertNotIn('web-review', names)

    def test_project_kind_selects_the_domain_guide(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(s, 'ROOT', Path(directory)):
            project = Path(directory) / 'projects' / 'API-1'
            project.mkdir(parents=True)
            (project / 'scope.json').write_text(json.dumps({
                'project': 'API-1', 'kind': 'api', 'authorization': 'A', 'scope': ['api.invalid'],
            }), encoding='utf-8')
            s.profile(Path(directory) / 'home', 'API-1', 'pentest-api', create=True)
            profile = Path(directory) / 'home' / 'profiles' / s.profile_id('API-1', 'pentest-api')
            skills = {path.parent.name for path in (profile / 'skills').glob('*/SKILL.md')}
            self.assertIn('authorization-review', skills)
            self.assertIn('api-review', skills)

    def test_live_toolsets_apply_only_to_domain_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            s.profile(home, 'demo', 'pentest-web-js', create=True,
                      agent_tools=('terminal', 'file'))
            settings = yaml.safe_load((home / 'profiles' / s.profile_id('demo', 'pentest-web-js')
                                       / 'config.yaml').read_text(encoding='utf-8'))
            self.assertEqual(settings['toolsets'], ['terminal', 'file'])
            self.assertIn('greybox.py', (home / 'profiles' / s.profile_id('demo', 'pentest-web-js')
                                         / 'SOUL.md').read_text(encoding='utf-8'))

            s.profile(home, 'demo', s.SUPERVISOR, create=True, agent_tools=('terminal',))
            supervisor = yaml.safe_load((home / 'profiles' / s.profile_id('demo', s.SUPERVISOR)
                                         / 'config.yaml').read_text(encoding='utf-8'))
            self.assertEqual(supervisor['toolsets'], ['mcp-ledger'])
            self.assertNotIn('workflow', supervisor['mcp_servers'])

    def test_conductor_profile_gets_orchestration_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            s.profile(home, 'demo', s.SUPERVISOR, create=True, conductor=True)
            profile = home / 'profiles' / s.profile_id('demo', s.SUPERVISOR)
            settings = yaml.safe_load((profile / 'config.yaml').read_text(encoding='utf-8'))
            server = settings['mcp_servers']['conductor']
            self.assertIn('conductor_mcp.py', ' '.join(server['args']))
            self.assertEqual(server['tools']['include'], list(s.CONDUCTOR_TOOLS))
            self.assertNotIn('approve_run', server['tools']['include'])
            self.assertNotIn('--allow-approval', server['args'])
            self.assertEqual(settings['toolsets'], ['terminal', 'file'])
            skills = {path.parent.name for path in (profile / 'skills').glob('*/SKILL.md')}
            self.assertEqual(skills, {'supervisor-brief', 'conductor-runbook'})
            soul = (profile / 'SOUL.md').read_text(encoding='utf-8')
            self.assertIn('conductor', soul)
            self.assertIn('confirmation phrase', soul)

    def test_conductor_chat_approval_adds_the_gates(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            s.profile(home, 'demo', s.SUPERVISOR, create=True, conductor=True,
                      chat_approval=True)
            profile = home / 'profiles' / s.profile_id('demo', s.SUPERVISOR)
            settings = yaml.safe_load((profile / 'config.yaml').read_text(encoding='utf-8'))
            server = settings['mcp_servers']['conductor']
            self.assertIn('approve_run', server['tools']['include'])
            self.assertIn('release_run', server['tools']['include'])
            self.assertIn('--allow-approval', server['args'])
            self.assertEqual(settings['mcp_servers']['conductor']['tools']['include'],
                             list(s.CONDUCTOR_TOOLS) + ['approve_run', 'release_run'])

    def test_conductor_mode_only_applies_to_the_supervisor(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            s.profile(home, 'demo', 'pentest-validator', create=True, conductor=True)
            settings = yaml.safe_load((home / 'profiles' / s.profile_id('demo', 'pentest-validator')
                                       / 'config.yaml').read_text(encoding='utf-8'))
            self.assertIn('workflow', settings['mcp_servers'])
            self.assertNotIn('conductor', settings['mcp_servers'])
            self.assertEqual(settings['toolsets'], [])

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
