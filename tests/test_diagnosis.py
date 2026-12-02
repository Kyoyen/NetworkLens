import unittest
from netlens.diagnosis import assess, trusted_system_probe


def sample(code=0, http=200, status='ok', route='no_explicit_proxy', target='https://example.com/'):
    return {'probes': [{'target': target, 'route': route, 'returncode': code, 'http_code': http, 'status': status}], 'facts': [], 'evidence': []}


class DiagnosisTests(unittest.TestCase):
    def test_success_is_scoped_and_gives_app_action(self):
        result = assess(sample())
        self.assertEqual(result['level'], 'ok')
        self.assertIn('通过连接检查', result['title'])
        self.assertIn('App', result['issues'][0]['steps'][0]['action'])
        self.assertIn('不携带浏览器登录', result['scope'])
        self.assertIn('VPN / TUN', result['scope'])
        self.assertEqual(result['checks'][0]['status'], 'unknown')

    def test_received_http_does_not_become_offline_for_tool_limits(self):
        for code, category in [(28, 'body_timeout'), (63, 'size_limit')]:
            with self.subTest(code=code):
                result = assess(sample(code, 200, 'warn'))
                self.assertEqual(result['issues'][0]['id'], category)
                self.assertEqual(result['level'], 'warn')
                self.assertNotEqual(result['title'], result['issues'][0]['title'])
                self.assertTrue('下载超时' in result['title'] or '下载量上限' in result['title'])
                self.assertTrue(result['issues'][0]['steps'])

    def test_redirect_does_not_claim_final_page_was_checked(self):
        result = assess(sample(0, 302, 'warn'))
        self.assertEqual(result['issues'][0]['id'], 'redirect')
        self.assertIn('跳转后的网页尚未检查', result['issues'][0]['title'])

    def test_error_stages_have_specific_steps(self):
        for code, category in [(5,'proxy_dns'),(6,'dns'),(7,'tcp'),(28,'timeout'),(35,'tls'),(60,'certificate'),(97,'proxy_handshake'),(52,'empty'),(56,'receive')]:
            with self.subTest(code=code):
                result = assess(sample(code,0,'error'))
                self.assertEqual(result['issues'][0]['id'],category)
                self.assertEqual(result['level'],'error')
                self.assertTrue(all(step['action'] and step['expected'] for step in result['issues'][0]['steps']))

    def test_http_statuses_have_distinct_actions(self):
        for http, category in [(401,'401'),(403,'403'),(407,'407'),(429,'429'),(503,'server'),(404,'http_error')]:
            with self.subTest(http=http):
                result=assess(sample(0,http,'warn'))
                self.assertEqual(result['issues'][0]['id'],category)
                self.assertIn('代理服务器要求登录' if http == 407 else 'HTTP', result['title'])
        result=assess(sample(0,429,'warn'))
        self.assertEqual(result['next_action'],'help')
        self.assertIn('暂停',result['issues'][0]['steps'][0]['action'])

    def test_legacy_probe_uses_matching_evidence(self):
        data=sample(28,200,'warn')
        del data['probes'][0]['returncode']
        data['evidence']=[{'id':'probe_no_explicit_proxy_https://example.com/','returncode':28}]
        self.assertEqual(assess(data)['issues'][0]['id'],'body_timeout')
        data['evidence']=[]
        self.assertEqual(assess(data)['issues'][0]['id'],'body_unknown')

    def test_grouping_and_proxy_comparison_are_target_specific(self):
        data=sample(28,0,'error')
        data['probes']+=sample(0,200,'ok','explicit_proxy')['probes']
        data['probes']+=sample(28,0,'error',target='https://other.example/')['probes']
        result=assess(data)
        self.assertEqual(result['issues'][0]['id'],'path_difference')
        self.assertEqual(sum(i['id']=='timeout' for i in result['issues']),1)
        self.assertEqual(result['level'],'warn')
        separate=sample(28,0,'error')
        separate['probes']+=sample(0,200,'ok','explicit_proxy','https://other.example/')['probes']
        self.assertNotIn('path_difference',[i['id'] for i in assess(separate)['issues']])

    def test_unknown_and_empty_do_not_claim_disconnected(self):
        for data in [{},sample(None,0,'unknown')]:
            result=assess(data)
            self.assertEqual(result['level'],'unknown')
            self.assertTrue(result['issues'][0]['steps'])

    def test_missing_response_at_limit_remains_unknown(self):
        result=assess(sample(63,0,'unknown'))
        self.assertEqual(result['issues'][0]['id'],'limit_unknown')
        self.assertEqual(result['level'],'unknown')
        self.assertNotIn('已连接到网站',result['issues'][0]['title'])

    def test_missing_legacy_completion_is_unknown(self):
        result=assess(sample(None,200,'warn'))
        self.assertEqual(result['level'],'unknown')
        self.assertIn('部分本机配置',result['explanation'])

    def test_search_terms_include_actual_code_and_no_credentials(self):
        data=sample(28,200,'warn',target='https://user:private@example.com/page?token=secret')
        issue=assess(data)['issues'][0]
        self.assertIn('curl 28',issue['search_terms'])
        self.assertIn('HTTP 200',issue['search_terms'])
        self.assertIn('example.com',issue['search_terms'])
        for secret in ['user:', 'private', 'token=', 'secret']:
            self.assertNotIn(secret,issue['search_terms'])
            self.assertNotIn(secret,issue['observed'])
        self.assertEqual(issue['targets'],[data['probes'][0]['target']])

    def test_missing_http_does_not_invent_a_status_code(self):
        issue=assess(sample(6,0,'error'))['issues'][0]
        self.assertIn('域名解析失败（DNS）',issue['title'])
        self.assertIn('curl 错误码 6',issue['observed'])
        self.assertIn('没有取得 HTTP 状态码',issue['observed'])
        self.assertNotIn('HTTP 未收到',issue['observed'])
        self.assertNotIn('HTTP 0',issue['search_terms'])

    def test_timeout_copy_distinguishes_connect_and_total_limits(self):
        issue=assess(sample(28,0,'error'))['issues'][0]
        self.assertNotIn('6 秒内',issue['title'])
        self.assertIn('3 秒',issue['meaning'])
        self.assertIn('6 秒',issue['meaning'])

    def test_summary_names_passing_and_affected_websites(self):
        data=sample(0,200,'ok',target='https://good.example/')
        data['probes']+=sample(28,200,'warn',target='https://slow.example/')['probes']
        result=assess(data)
        self.assertEqual(result['title'],'1 个网址通过检查，1 个网址下载超时')
        self.assertIn('通过连接检查：good.example',result['explanation'])
        self.assertIn('需要查看：slow.example',result['explanation'])
        self.assertIn('没有测试 App 登录、聊天、上传和视频通话',result['explanation'])

    def test_failed_proxy_is_not_shown_as_healthy(self):
        result=assess(sample(7,0,'error','explicit_proxy'))
        check=next(c for c in result['checks'] if c['id']=='proxy')
        self.assertEqual(check['status'],'error')


    def test_skipped_proxy_is_distinct_from_unknown(self):
        check = next(c for c in assess(sample())['checks'] if c['id'] == 'proxy')
        self.assertEqual(check['status'], 'info')
        self.assertEqual(check['status_text'], '未设置，已跳过')
        self.assertNotIn('curl 0', assess(sample())['issues'][0]['search_terms'])


class ConfiguredProxyDiagnosis(unittest.TestCase):
    def setUp(self):
        self.data = sample(35, 0, 'error')
        self.proxy = sample(route='explicit_proxy')['probes'][0]
        self.proxy.update(proxy_source='system', proxy_address='http://127.0.0.1:7897')
        self.data['probes'].append(self.proxy)
        self.fields = dict(HTTPSEnable='1', HTTPSProxy='127.0.0.1', HTTPSPort='7897')
        self.data['fingerprint'] = {'系统代理': self.fields}

    def test_system_download_overrides_direct_transport_failures_for_same_url(self):
        self.data['probes'] += sample(28, 0, 'error', target='https://other.example/')['probes']
        self.data['probes'].append(dict(self.proxy, target='https://other.example/'))
        result = assess(self.data)
        self.assertEqual(result['level'], 'ok')
        self.assertIn('经系统代理', result['title'])
        self.assertIn('2 个网址', result['explanation'])
        self.assertEqual([(i['id'], i['level']) for i in result['issues']], [('app_proxy_hint', 'info')])
        self.assertEqual(len(result['issues'][0]['targets']), 2)

    def test_working_proxy_does_not_cover_a_different_target(self):
        self.data['probes'] += sample(60, 0, 'error', target='https://other.example/')['probes']
        result = assess(self.data)
        self.assertEqual(result['level'], 'warn')
        self.assertEqual(result['issues'][0]['id'], 'certificate')
        self.assertEqual(result['issues'][0]['targets'], ['https://other.example/'])

    def test_manual_different_port_unknown_and_tun_do_not_override_direct(self):
        for fields, change in [
            (self.fields, dict(proxy_source='manual', proxy_address='http://127.0.0.1:7890')),
            (self.fields, dict(system_proxy_for_target=False)),
            (dict(HTTPEnable=1, HTTPProxy='127.0.0.1', HTTPPort=7897), {}),
            ({}, {}),
        ]:
            with self.subTest(fields=fields, change=change):
                data = {**self.data, 'fingerprint': {'系统代理': fields, 'IPv4 默认路由': {'interface': 'utun5'}},
                        'probes': [self.data['probes'][0], {**self.proxy, **change}]}
                self.assertEqual(assess(data)['level'], 'warn')
                self.assertIn('tls', [i['id'] for i in assess(data)['issues']])

    def test_legacy_exceptions_reparsed_before_authorizing_proxy(self):
        raw = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.internal.test
  }
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7897
}"""
        self.fields.update(ExceptionsList='<array> {')
        self.assertFalse(trusted_system_probe(self.data, self.proxy))
        self.data['evidence'] = [dict(id='proxy', status='ok', output=raw)]
        self.assertTrue(trusted_system_probe(self.data, self.proxy))
        self.assertFalse(trusted_system_probe(self.data, dict(self.proxy, target='https://one.internal.test/')))

    def test_legacy_interface_only_proxy_does_not_mask_a_direct_failure(self):
        raw = """<dictionary> {
  __SCOPED__ : <dictionary> {
    en9 : <dictionary> {
      HTTPSEnable : 1
      HTTPSProxy : 127.0.0.1
      HTTPSPort : 7897
    }
  }
}"""
        self.data['evidence'] = [dict(id='proxy', status='ok', output=raw)]
        self.assertFalse(trusted_system_probe(self.data, self.proxy))
        self.assertEqual(assess(self.data)['level'], 'warn')

    def test_system_failures_and_http_limits_survive_successful_direct(self):
        self.data['probes'][0] = sample()['probes'][0]
        for curl, http, category in [(7, 0, 'tcp'), (28, 200, 'body_timeout'), (0, 407, '407'), (0, 503, 'server')]:
            self.proxy.update(returncode=curl, http_code=http, status='warn' if http else 'error')
            result = assess(self.data)
            self.assertIn(result['level'], ('error', 'warn'))
            self.assertEqual(result['issues'][0]['id'], category)
            self.assertIn('系统代理', result['title'])

    def test_different_urls_on_same_host_count_separately(self):
        self.data['probes'] += sample(target='https://example.com/download')['probes']
        self.assertIn('2 个网址通过连接检查', assess(self.data)['title'])


if __name__=='__main__':
    unittest.main()
