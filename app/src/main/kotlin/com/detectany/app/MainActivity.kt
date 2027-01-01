package com.detectany.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource as label
import com.detectany.app.ui.CheckScreen
import com.detectany.app.ui.theme.SharkTheme
import com.detectany.online.OnlineSdk.Tier
import com.detectany.online.ScanConsent

class MainActivity : ComponentActivity() {
    private var session: ScanSession? = null
    private var state by mutableStateOf<ScanState>(ScanState.Idle)
    private var consent by mutableStateOf<ScanConsent?>(null)

    private fun dismissReview() {
        consent?.close()
        consent = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SharkTheme {
                var tier by remember { mutableStateOf(Tier.L1) }
                CheckScreen(
                    tier = tier,
                    state = state,
                    onSelect = { level ->
                        if (tier != level && session == null && consent == null) {
                            tier = level
                            state = ScanState.Idle
                        }
                    },
                    onAction = {
                        if (session != null) cancel()
                        else if (consent == null) consent = if (tier == Tier.L1) ScanConsent.candidate(tier)
                            else ScanConsent.candidateWithInventory(tier)
                    },
                )
                consent?.let { review ->
                    AlertDialog(
                        onDismissRequest = ::dismissReview,
                        title = { Text(label(R.string.allow, review.tier.name)) },
                        text = { ReviewText(review) },
                        confirmButton = {
                            TextButton(onClick = {
                                if (review !== consent || review.tier != tier || session != null ||
                                    !review.approve()) return@TextButton
                                consent = null
                                state = ScanState.Waiting
                                session = ScanSession(this@MainActivity, review) {
                                    session = null
                                    state = it
                                }.also { it.start() }
                            }) { Text(label(R.string.approve)) }
                        },
                        dismissButton = {
                            TextButton(onClick = ::dismissReview) { Text(label(R.string.cancel)) }
                        },
                    )
                }
            }
        }
    }

    private fun cancel() {
        session?.close()
        session = null
        state = ScanState.Cancelled
    }

    override fun onStop() {
        dismissReview()
        if (session != null) cancel()
        super.onStop()
    }
}

@Composable
private fun ReviewText(review: ScanConsent) {
    var expanded by remember(review) { mutableStateOf(false) }
    val scope = when (review.tier) {
        Tier.L1 -> R.string.scope_quick
        Tier.L2 -> R.string.scope_full
        Tier.L3 -> R.string.scope_deep
    }
    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (expanded) {
            TextButton(onClick = { expanded = false }) { Text(label(R.string.less)) }
            Text(review.candidateNotice(LocalContext.current))
        } else {
            Text(label(scope))
            Text(label(R.string.send_once, label(R.string.notice)))
            TextButton(onClick = { expanded = true }) { Text(label(R.string.more)) }
        }
    }
}
