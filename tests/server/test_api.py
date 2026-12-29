import asyncio
from unittest import mock

from aiorpcx import RPCError
from electrumx import Controller, Env
from electrumx.server.session import FiroElectrumX

loop = asyncio.new_event_loop()


def set_env():
    env = mock.create_autospec(Env)
    env.coin = mock.Mock()
    env.coin.SESSIONCLS.protocol_min_max_strings = lambda : ["1.1", "1.4"]
    env.loop_policy = None
    env.max_sessions = 0
    env.max_subs = 0
    env.max_send = 0
    env.bandwidth_limit = 0
    env.identities = ''
    env.tor_proxy_host = env.tor_proxy_port = None
    env.peer_discovery = env.PD_SELF = False
    env.daemon_url = 'http://localhost:8000/'
    return env


async def coro(res):
    return res


def raise_exception(msg):
    raise RPCError(1, msg)


def ensure_text_exception(test, exception):
    res = err = None
    try:
        res = loop.run_until_complete(test)
    except Exception as e:
        err = e
    assert isinstance(err, exception), (res, err)


def test_dummy():
    assert True

def _test_transaction_get():
    async def test_verbose_ignore_by_backend():
        env = set_env()
        sut = Controller(env)
        sut.daemon_request = mock.Mock()
        sut.daemon_request.return_value = coro('11'*32)
        res = await sut.transaction_get('ff'*32, True)
        assert res == '11'*32

    async def test_verbose_ok():
        env = set_env()
        sut = Controller(env)
        sut.daemon_request = mock.Mock()
        response = {
            "hex": "00"*32,
            "blockhash": "ff"*32
        }
        sut.daemon_request.return_value = coro(response)
        res = await sut.transaction_get('ff'*32, True)
        assert res == response

        response = {
            "hex": "00"*32,
            "blockhash": None
        }
        sut.daemon_request.return_value = coro(response)
        res = await sut.transaction_get('ff'*32, True)
        assert res == response

    async def test_no_verbose():
        env = set_env()
        sut = Controller(env)
        sut.daemon_request = mock.Mock()
        response = 'cafebabe'*64
        sut.daemon_request.return_value = coro(response)
        res = await sut.transaction_get('ff'*32)
        assert res == response

    async def test_verbose_failure():
        env = set_env()
        sut = Controller(env)
        sut.daemon_request = mock.Mock()
        sut.daemon_request.return_value = coro(
            raise_exception('some unhandled error'))
        await sut.transaction_get('ff' * 32, True)

    async def test_wrong_txhash():
        env = set_env()
        sut = Controller(env)
        sut.daemon_request = mock.Mock()
        await sut.transaction_get('cafe')
        sut.daemon_request.assert_not_called()

    loop.run_until_complete(asyncio.gather(
        *[
            test_verbose_ignore_by_backend(),
            test_verbose_ok(),
            test_no_verbose()
        ]
    ))

    for error_test in [test_verbose_failure, test_wrong_txhash]:
        ensure_text_exception(error_test(), RPCError)


def test_firo_block_height():
    async def test_main_chain_block():
        sut = mock.Mock()
        sut.daemon_request = mock.Mock()
        sut.daemon_request.return_value = coro({
            'confirmations': 10,
            'height': 1234,
        })
        sut.bump_cost = mock.Mock()

        block_hash = 'aa' * 32
        res = await FiroElectrumX.block_height(sut, block_hash)

        assert res == 1234
        sut.daemon_request.assert_called_once_with('getblockheader', block_hash)
        sut.bump_cost.assert_called_once_with(1.0)

    async def test_orphan_block():
        sut = mock.Mock()
        sut.daemon_request = mock.Mock()
        sut.daemon_request.return_value = coro({
            'confirmations': -1,
            'height': 1234,
        })
        sut.bump_cost = mock.Mock()

        await FiroElectrumX.block_height(sut, 'aa' * 32)

    async def test_invalid_block_hash():
        sut = mock.Mock()
        sut.daemon_request = mock.Mock()

        await FiroElectrumX.block_height(sut, 'cafe')

    loop.run_until_complete(test_main_chain_block())

    for error_test in [test_orphan_block, test_invalid_block_hash]:
        ensure_text_exception(error_test(), RPCError)


def test_firo_block_height_handler_registered():
    sut = object.__new__(FiroElectrumX)
    sut.request_handlers = {}
    sut.block_height = mock.Mock()
    sut.getanonymityset = mock.Mock()
    sut.getmintmetadata = mock.Mock()
    sut.getusedcoinserials = mock.Mock()
    sut.getlatestcoinid = mock.Mock()
    sut.getsparkanonymityset = mock.Mock()
    sut.getsparkanonymitysetmeta = mock.Mock()
    sut.getsparkanonymitysetsector = mock.Mock()
    sut.getsparkmintmetadata = mock.Mock()
    sut.getusedcoinstags = mock.Mock()
    sut.getusedcoinstagstxhashes = mock.Mock()
    sut.getsparklatestcoinid = mock.Mock()
    sut.getfeerate = mock.Mock()
    sut.getmempoolsparktxids = mock.Mock()
    sut.getmempoolsparktxs = mock.Mock()
    sut.getsparknames = mock.Mock()
    sut.getsparknamedata = mock.Mock()
    sut.verifymessagewithsparkaddress = mock.Mock()
    sut.checkifmncollateral = mock.Mock()

    with mock.patch.object(FiroElectrumX.__bases__[0], 'set_request_handlers'):
        FiroElectrumX.set_request_handlers(sut, (1, 4))

    assert sut.request_handlers['blockchain.block.height'] == sut.block_height
    assert (sut.request_handlers['spark.verifymessagewithsparkaddress'] ==
            sut.verifymessagewithsparkaddress)


def test_firo_verify_message_with_spark_address():
    async def test_valid_request():
        sut = mock.Mock()
        sut.daemon_request = mock.Mock(return_value=coro(True))
        sut.bump_cost = mock.Mock()

        address = 's' * 144
        proof = 'ab' * 130
        result = await FiroElectrumX.verifymessagewithsparkaddress(
            sut, address, proof, 'forum challenge')

        assert result is True
        sut.daemon_request.assert_called_once_with(
            'verifymessagewithsparkaddress',
            [address, proof, 'forum challenge'])
        sut.bump_cost.assert_called_once_with(5.0)

    async def test_invalid_request(args):
        sut = mock.Mock()
        sut.daemon_request = mock.Mock()
        sut.bump_cost = mock.Mock()

        await FiroElectrumX.verifymessagewithsparkaddress(sut, *args)

    loop.run_until_complete(test_valid_request())

    valid_address = 's' * 144
    valid_proof = 'ab' * 130
    invalid_requests = [
        (1, valid_proof, 'message'),
        (valid_address[:-1], valid_proof, 'message'),
        (valid_address, valid_proof[:-2], 'message'),
        (valid_address, 'zz' * 130, 'message'),
        (valid_address, valid_proof, '€' * 342),
        (valid_address, valid_proof, '\ud800'),
    ]
    for args in invalid_requests:
        ensure_text_exception(test_invalid_request(args), RPCError)
