import dev.shuriko.vpn.connect.OsDesktopKillSwitchDriver
import dev.shuriko.vpn.desktop.app.model.DesktopAppUiState
import dev.shuriko.vpn.desktop.app.model.DesktopConnectionPhase
import dev.shuriko.vpn.desktop.core.platform.WgCliDesktopTunnelDriver
import dev.shuriko.vpn.desktop.feature.home.logic.DesktopConnectionCoordinator
import dev.shuriko.vpn.desktop.testutil.DesktopTestFixtures
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Shuriko's real connection, tunnel and kill switch code without the window. Reads commands from stdin. */
fun main(args: Array<String>) = runBlocking {
    val node = DesktopTestFixtures.sampleNode(agentUrl = args[0])
    val settings = DesktopTestFixtures.createSettingsStore(seedValidCachedToken = true).apply {
        killSwitch = true
        lanBypass = args[1] == "lan-allowed"
        plan = "paid"
        vpnDisclosureAccepted = true
    }
    val client = DesktopTestFixtures.createTestVpnClient(
        settingsStore = settings,
        tunnelDriver = WgCliDesktopTunnelDriver(),
        killSwitchDriver = OsDesktopKillSwitchDriver(),
    )
    val state = MutableStateFlow(DesktopAppUiState(plan = "paid", servers = listOf(node), selectedServerId = node.id))
    val coordinator = DesktopConnectionCoordinator(
        client = client,
        uiState = state,
        showDisconnectConfirmFlag = MutableStateFlow(false),
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
        ioDispatcher = Dispatchers.IO,
        resolveEffectiveSelectedServer = { node },
    )
    coordinator.reconcileStartupOrphan()
    println("ready")
    while (true) {
        val wanted = when (readlnOrNull() ?: break) {
            "connect" -> {
                coordinator.connectToServer(node)
                setOf(DesktopConnectionPhase.ACTIVE, DesktopConnectionPhase.ERROR)
            }
            else -> setOf(DesktopConnectionPhase.ERROR)
        }
        val settled = withTimeout(60_000) { state.first { it.connectionPhase in wanted } }
        println("${settled.connectionPhase} ${settled.failureReason} kill switch ${client.killSwitchDriver.currentPolicy.mode}")
    }
}
