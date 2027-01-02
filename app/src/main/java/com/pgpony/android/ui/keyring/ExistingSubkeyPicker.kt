// ExistingSubkeyPicker.kt
// PGPony Android 4.9.0 (item 8): the "Existing key" half of the Add subkey
// sheet. Picks one of your keys that fits (KeyRepository.existingSubkeyChoices),
// what it is for, and its passphrase when it has another one than this key.

package com.pgpony.android.ui.keyring

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.pgpony.android.R
import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.data.repository.KeyRepository
import com.pgpony.android.ui.components.PassphraseVisibilityToggle
import com.pgpony.android.ui.util.keepsKeyboard

/** The key picked in the sheet and what it will be bound for. */
data class ExistingSubkeyPick(
    val choice: KeyRepository.ExistingSubkeyChoice,
    val use: ClassicalSubkeyGen.Capability
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ExistingSubkeyPicker(
    choices: List<KeyRepository.ExistingSubkeyChoice>,
    selected: ExistingSubkeyPick,
    onSelect: (ExistingSubkeyPick) -> Unit,
    sourcePassphrase: String,
    onSourcePassphrase: (String) -> Unit,
    enabled: Boolean = true
) {
    var menuOpen by remember { mutableStateOf(false) }
    var shown by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                stringResource(R.string.add_subkey_existing_label),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Box {
                OutlinedButton(
                    onClick = { menuOpen = true },
                    enabled = enabled,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ExistingSubkeyLabel(selected.choice, Modifier.weight(1f))
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    choices.forEach { c ->
                        DropdownMenuItem(
                            text = { ExistingSubkeyLabel(c) },
                            onClick = {
                                menuOpen = false
                                // The use stays when the new key can do it too.
                                onSelect(ExistingSubkeyPick(c, selected.use.takeIf { it in c.uses } ?: c.uses.first()))
                            }
                        )
                    }
                }
            }
        }
        if (selected.choice.uses.size > 1) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    stringResource(R.string.key_detail_add_subkey_use_label),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    selected.choice.uses.forEach { u ->
                        FilterChip(
                            selected = u == selected.use,
                            enabled = enabled,
                            onClick = { onSelect(selected.copy(use = u)) },
                            label = { Text(subkeyUsageLabel(usageOf(u))) }
                        )
                    }
                }
            }
        } else {
            Text(
                subkeyUsageLabel(usageOf(selected.use)),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary
            )
        }
        Text(
            stringResource(R.string.add_subkey_existing_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        OutlinedTextField(
            value = sourcePassphrase,
            onValueChange = onSourcePassphrase,
            label = { Text(stringResource(R.string.add_subkey_existing_passphrase_label)) },
            visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = { PassphraseVisibilityToggle(shown) { shown = !shown } },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            singleLine = true,
            enabled = enabled,
            modifier = Modifier.keepsKeyboard().fillMaxWidth()
        )
    }
}

/** Two lines: whose key it is, then its algorithm and whether it is the primary or which subkey. */
@Composable
private fun ExistingSubkeyLabel(choice: KeyRepository.ExistingSubkeyChoice, modifier: Modifier = Modifier) {
    val source = choice.source
    Column(modifier) {
        Text(
            source.userName.ifBlank { source.userEmail.ifBlank { source.userID } } + " (" + source.shortFingerprint + ")",
            style = MaterialTheme.typography.bodyMedium,
            maxLines = 1
        )
        Text(
            if (choice.isPrimary) stringResource(R.string.add_subkey_existing_primary, choice.algorithmLabel)
            else stringResource(R.string.add_subkey_existing_subkey, choice.algorithmLabel, keyIdOf(choice.fingerprint)),
            style = MaterialTheme.typography.bodySmall
        )
    }
}

/** The long key ID in a fingerprint: its end for a v4 key, its start for a v6 one. */
internal fun keyIdOf(fingerprint: String): String =
    if (fingerprint.length > 40) fingerprint.take(16) else fingerprint.takeLast(16)

private fun usageOf(use: ClassicalSubkeyGen.Capability): AddSubkeyChoice.Usage = when (use) {
    ClassicalSubkeyGen.Capability.SIGN -> AddSubkeyChoice.Usage.SIGN
    ClassicalSubkeyGen.Capability.ENCRYPT -> AddSubkeyChoice.Usage.ENCRYPT
    ClassicalSubkeyGen.Capability.AUTHENTICATE -> AddSubkeyChoice.Usage.AUTHENTICATE
}
