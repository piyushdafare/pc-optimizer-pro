package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.pcoptimizerpro.app.deck.PcDeckState
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.theme.StatusRed

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingSheet(
    deckState: PcDeckState,
    onDismiss: () -> Unit,
    onRequestCameraForQr: () -> Unit,
    onSubmitPairingUri: (String) -> Unit,
    onSubmitManual: (endpoint: String, pinHex: String) -> Unit,
    onConfirmSas: () -> Unit,
    onCancelSas: () -> Unit,
) {
    var uriInput by remember { mutableStateOf("") }
    var endpointInput by remember { mutableStateOf("") }
    var pinInput by remember { mutableStateOf("") }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Pair Windows PC (mTLS 1.3)", style = MaterialTheme.typography.headlineSmall)

            deckState.localIdentity?.let { id ->
                Text(
                    text = "This device (${id.algorithm}): ${id.shortFingerprint}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (!deckState.lastErrorMessage.isNullOrBlank()) {
                Text(
                    text = deckState.lastErrorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = StatusRed,
                )
            }

            val pending = deckState.pendingSas
            if (pending != null) {
                ApexCard {
                    Text("Verify 6-Digit SAS Code", style = MaterialTheme.typography.titleMedium, color = AccentBlue)
                    Text(
                        text = "Confirm that your Windows PC displays this exact code before trusting its SPKI fingerprint:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = pending.sasCode6Digit.chunked(3).joinToString(" "),
                        fontSize = 36.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = StatusGreen,
                        modifier = Modifier.align(Alignment.CenterHorizontally),
                    )
                    Text(
                        text = "Endpoint: ${pending.endpoint.formatted}\nRemote Pin: ${pending.remoteSpkiSha256Hex.take(16).uppercase()}…",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onCancelSas, modifier = Modifier.weight(1f)) {
                            Text("Cancel")
                        }
                        Button(onClick = onConfirmSas, modifier = Modifier.weight(1f)) {
                            Text("Codes Match")
                        }
                    }
                }
            } else {
                ApexCard {
                    Text("Pairing URI (QR Payload)", style = MaterialTheme.typography.titleSmall)
                    OutlinedTextField(
                        value = uriInput,
                        onValueChange = { uriInput = it },
                        label = { Text("apexopt://pair?host=…&port=…&pin=…") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onRequestCameraForQr, modifier = Modifier.weight(1f)) {
                            Text("Scan QR")
                        }
                        Button(
                            onClick = { onSubmitPairingUri(uriInput) },
                            enabled = uriInput.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Verify URI")
                        }
                    }
                }

                ApexCard {
                    Text("Manual Endpoint & SPKI Pin", style = MaterialTheme.typography.titleSmall)
                    OutlinedTextField(
                        value = endpointInput,
                        onValueChange = { endpointInput = it },
                        label = { Text("LAN IP:Port (e.g. 192.168.1.42:49491)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { pinInput = it },
                        label = { Text("64-hex SHA-256 SPKI fingerprint") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = { onSubmitManual(endpointInput, pinInput) },
                        enabled = endpointInput.isNotBlank() && pinInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Compute SAS Code")
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
