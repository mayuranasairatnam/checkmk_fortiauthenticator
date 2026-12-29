"""
Build FortiAuthenticator special-agent commands with Checkmk secret references.
"""
from cmk.server_side_calls.v1 import Secret, SpecialAgentCommand, SpecialAgentConfig, noop_parser


def commands(params, host_config):
    """
    Build a FortiAuthenticator command from the special-agent rule and host address.

    Input:
        params: FortiAuthenticator rule parameters, including the API key and optional widget token references.
        host_config: Checkmk host configuration.

    Output:
        Yields the command arguments for the FortiAuthenticator special agent.

    """
    password = params.get('password')
    if not isinstance(password, Secret):
        raise TypeError('Expected a Checkmk Secret for the API key')
    address = host_config.primary_ip_config.address or host_config.name
    args = ['--address', address, '--user', params['user'], '--password-id', password]
    if 'widget_token' in params:
        if not isinstance(params['widget_token'], Secret):
            raise TypeError('Expected a Checkmk Secret for the widget token')
        args.extend(['--widget-token-id', params['widget_token']])
    if params.get('port') is not None:
        args.extend(['--port', str(params['port'])])
    if params.get('timeout') is not None:
        args.extend(['--timeout', str(params['timeout'])])
    if params.get("tls", "verify") == "skip":
        args.append('--no-cert-check')
    if params.get('sections'):
        args.extend(['--sections', ','.join(params['sections'])])
    yield SpecialAgentCommand(command_arguments=args)


special_agent_fortiauthenticator = SpecialAgentConfig(name='fortiauthenticator', parameter_parser=noop_parser, commands_function=commands)
