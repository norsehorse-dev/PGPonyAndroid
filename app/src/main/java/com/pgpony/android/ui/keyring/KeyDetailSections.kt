// KeyDetailSections.kt
// PGPony Android — Phase A4a
//
// Section composables that make up the body of KeyDetailScreen. Each
// section maps 1:1 to an iOS KeyDetailView Section { } block:
//
//   HeaderSection           ←  iOS "Header Section"
//   FingerprintSection      ←  iOS "Fingerprint"
//   DetailsSection          ←  iOS "Details"
//   ContactSection          ←  iOS "Contact"
//   NotesSection            ←  iOS "Notes"
//   QRSection               ←  iOS "QR Code" button row
//   ActionsSection          ←  iOS "Actions"
//   DangerZoneSection       ←  iOS "Danger Zone"
//
// A4a renders all sections with data, but action-side controls
// (TrustLevel picker, Contact picker, Notes editor, Share / Export /
// Set Default / Upload / Revoke / Delete) route through an
// onComingSoon(label) callback which the host screen surfaces as a
// snackbar. A4b replaces each onComingSoon site with the real handler.
//
// SectionGroup is a thin Surface+Column wrapper that gives every
// section the iOS-style grouped-list visual (rounded corners on the
// surface variant, group title above). It's the Compose equivalent of
// SwiftUI's Section() inside a List with .insetGrouped style.

package com.pgpony.android.ui.keyring

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.automirrored.filled.Label
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.Report
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.pgpony.android.R
import com.pgpony.android.crypto.SubkeyCapability
import com.pgpony.android.crypto.UserIdService
import com.pgpony.android.data.PGPKeyEntity
import com.pgpony.android.data.TrustLevel
import com.pgpony.android.ui.components.TrustBadge
import java.util.Date
import java.util.Locale
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.material3.minimumInteractiveComponentSize

/**
 * Phase A13 — stable English routing keys for action dispatch.
 *
 * Action-row composables pass one of these constants to their
 * onComingSoon callback; KeyDetailScreen's dispatchAction matches
 * against the same constants to choose what to do. The constants
 * are intentionally English — they're internal IDs, never shown to
 * the user. Localized labels come from string resources at the
 * call sites (label = stringResource(R.string.key_detail_action_*)).
 *
 * This decouples display labels from dispatch keys so localization
 * doesn't break routing.
 */
internal object KeyDetailActionIds {
    const val CHANGE_TRUST = "Change Trust Level"
    const val ADD_NOTES = "Add notes"
    const val EDIT_NOTES = "Edit notes"
    const val LINK_CONTACT = "Link to Contact"
    const val AUTO_MATCH_EMAIL = "Auto-match by email"
    const val UNLINK_CONTACT = "Unlink Contact"
    const val SHARE_PUBLIC_KEY = "Share Public Key"
    const val CHANGE_CARD_PIN = "Change Card PIN"
    const val SET_AS_DEFAULT = "Set as Default Key"
    const val UPLOAD_TO_KEY_SERVER = "Upload to Key Server"
    const val CHECK_KEY_SERVER = "Check Key Server"
    // 4.0.0 Phase 2 (iOS v7.1.1 F5)
    const val REFRESH_KEY_SERVER = "Refresh from Key Server"
    const val DELETE_KEY = "Delete Key"
    const val REVOKE_KEY = "Revoke Key"
    const val EXPORT_REVOCATION_CERT = "Export Revocation Certificate"
    const val EXPORT_PRIVATE_KEY = "Export Private Key"
    const val CHANGE_PASSPHRASE = "Change Passphrase"
    // 4.7.0 RC4 (item 13, #71)
    const val MOVE_TO_CARD = "Move to Security Key"
}

// ── SectionGroup — visual wrapper for grouped-list sections ────────────

/**
 * Material 3 equivalent of SwiftUI's grouped-list Section. The optional
 * [title] renders above the surface in the iOS section-header style
 * (small, uppercase-ish, secondary color). Section content sits on a
 * rounded surfaceVariant background so adjacent sections separate
 * visually.
 */
@Composable
private fun SectionGroup(
    title: String? = null,
    content: @Composable () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        if (title != null) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 24.dp, end = 16.dp, bottom = 6.dp, top = 4.dp)
            )
        }
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        ) {
            Column(modifier = Modifier.padding(vertical = 4.dp)) {
                content()
            }
        }
    }
}

// ── Detail row helper (iOS DetailRow equivalent) ───────────────────────

/**
 * Label-on-left / value-on-right row used inside DetailsSection. The
 * optional [valueColor] override is for "Expires" rows that switch to
 * red when expired / orange when imminent. The optional [icon] sits to
 * the left of the value (matches iOS pattern for "iCloud Sync" rows).
 */
@Composable
private fun DetailRow(
    label: String,
    value: String,
    valueColor: Color? = null,
    icon: ImageVector? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(14.dp)
            )
            Spacer(modifier = Modifier.width(4.dp))
        }
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = valueColor ?: MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

/**
 * 4.8.3 (#90): a detail row whose value can run long, with the value on its
 * own lines under the label. In [DetailRow] the value takes its full width
 * first, so "not on" followed by every lookup server pushed the label off
 * the row.
 */
@Composable
private fun StackedDetailRow(label: String, value: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 2.dp)
        )
    }
}

// ── Action row helper — tappable label + icon ─────────────────────────

/**
 * Material 3 row mimicking iOS Section { Button(action:) { Label(...) } }.
 * Used by ContactSection, NotesSection, QRSection, ActionsSection,
 * DangerZoneSection. Tint is configurable so destructive (red) and
 * sensitive (orange) actions can stand out while neutral actions stay
 * on the primary indigo.
 */
@Composable
private fun ActionRow(
    icon: ImageVector,
    label: String,
    tint: Color = Color(0xFF8B5CF6),
    enabled: Boolean = true,
    // 4.0.0 Phase 2 — optional trailing slot (inline spinner for the
    // keyserver check/refresh rows). Null keeps the pre-4.0 layout.
    trailing: (@Composable () -> Unit)? = null,
    onClick: () -> Unit
) {
    val effectiveTint = if (enabled) tint else MaterialTheme.colorScheme.onSurfaceVariant
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = effectiveTint,
            modifier = Modifier.size(20.dp)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = effectiveTint
        )
        if (trailing != null) {
            Spacer(modifier = Modifier.weight(1f))
            trailing()
        }
    }
}

/** 4.0.0 Phase 2 — small inline spinner for in-flight ActionRows. */
@Composable
private fun ActionRowSpinner() {
    CircularProgressIndicator(
        modifier = Modifier.size(16.dp),
        strokeWidth = 2.dp
    )
}

// ── Header section ────────────────────────────────────────────────────

/**
 * Hero avatar + display name + email + key-pair / default badges.
 * Mirrors iOS KeyDetailView "Header Section" (lines 46-92). No
 * SectionGroup wrapping — the header sits at the top of the screen
 * without a grouped-list surface to match the iOS .listRowBackground(.clear) feel.
 */
@Composable
private fun CopyableEmailRow(
    email: String,
    style: androidx.compose.ui.text.TextStyle,
    color: Color,
    onCopy: ((String) -> Unit)?
) {
    if (onCopy == null) {
        Text(text = email, style = style, color = color)
        return
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.clickable { onCopy(email) }
    ) {
        Text(text = email, style = style, color = color)
        Spacer(modifier = Modifier.width(4.dp))
        Icon(
            imageVector = Icons.Filled.ContentCopy,
            contentDescription = stringResource(R.string.key_detail_copy_email_cd),
            tint = color,
            modifier = Modifier.size(14.dp)
        )
    }
}

@Composable
fun KeyHeaderSection(
    key: PGPKeyEntity,
    onCopyEmail: ((String) -> Unit)? = null,
    onAvatarClick: (() -> Unit)? = null,
    /** 4.6.0 (item 1): open the note editor from the header. */
    onEditLabel: (() -> Unit)? = null
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = if (onAvatarClick != null)
                Modifier.clip(CircleShape).clickable { onAvatarClick() } else Modifier
        ) {
            KeyAvatarHero(key = key)
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            val titleIsEmail = key.userName.isBlank() && key.userEmail.isNotBlank()
            Text(
                text = key.userName.ifBlank { key.userEmail },
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = if (titleIsEmail && onCopyEmail != null)
                    Modifier.clickable { onCopyEmail(key.userEmail) } else Modifier
            )
            if (key.userName.isNotBlank() && key.userEmail.isNotBlank()) {
                // #45: tap the email to copy it.
                CopyableEmailRow(
                    email = key.userEmail,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    onCopy = onCopyEmail
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(top = 4.dp)
            ) {
                // 4.7.0 (item 34, #43): a key on a card reads as a key pair, on a card.
                KeyTypeChip(isKeyPair = key.isOwnKey, onCard = key.isCardBacked)
                if (key.isDefault) {
                    DefaultChip()
                }
            }
            // 4.6.0 (item 1): the key's label (the note's first line), or a way
            // to add one, right under the identity instead of only at the bottom.
            if (onEditLabel != null) {
                val label = key.noteLabel
                Row(
                    modifier = Modifier
                        .padding(top = 2.dp)
                        .clip(RoundedCornerShape(50))
                        .clickable { onEditLabel() }
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = if (label != null) Icons.AutoMirrored.Filled.Label else Icons.Filled.Edit,
                        contentDescription = null,
                        modifier = Modifier.size(14.dp),
                        tint = MaterialTheme.colorScheme.tertiary
                    )
                    Text(
                        text = label ?: stringResource(R.string.key_detail_label_add),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.tertiary,
                        maxLines = 1,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun KeyTypeChip(isKeyPair: Boolean, onCard: Boolean = false) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Icon(
            imageVector = if (isKeyPair) Icons.Filled.VpnKey else Icons.Filled.Key,
            contentDescription = null,
            modifier = Modifier.size(14.dp),
            tint = if (isKeyPair) Color(0xFF8B5CF6) else MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = when {
                isKeyPair && onCard -> stringResource(R.string.key_detail_type_key_pair_on_card)
                isKeyPair -> stringResource(R.string.key_detail_type_key_pair)
                else -> stringResource(R.string.key_detail_type_public_key)
            },
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = if (isKeyPair) Color(0xFF8B5CF6) else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun DefaultChip() {
    Surface(
        shape = RoundedCornerShape(50),
        color = Color(0xFF8B5CF6)
    ) {
        Text(
            text = stringResource(R.string.key_detail_badge_default),
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp),
            fontWeight = FontWeight.Bold,
            color = Color.White,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

// ── Fingerprint section ────────────────────────────────────────────────

/**
 * The big monospaced fingerprint block with tap-to-copy. iOS-equivalent
 * behavior: tap anywhere in the row → clipboard write + "Copied!"
 * inline feedback that auto-resets after 2 seconds. The
 * [copiedRecently] flag is owned by the VM; the actual clipboard call
 * is the caller's job (LocalClipboardManager is a Composable concern).
 */
@Composable
fun FingerprintSection(
    key: PGPKeyEntity,
    copiedRecently: Boolean,
    onCopy: () -> Unit,
    onShare: () -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_fingerprint)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = key.formattedFingerprint,
                style = MaterialTheme.typography.bodyMedium.copy(
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium
                ),
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.fillMaxWidth().clickable(onClick = onCopy)
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.clickable(onClick = onCopy)
                ) {
                    Icon(
                        imageVector = if (copiedRecently) Icons.Filled.CheckCircle else Icons.Filled.ContentCopy,
                        contentDescription = null,
                        tint = if (copiedRecently) Color(0xFF22C55E) else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (copiedRecently) stringResource(R.string.key_detail_fingerprint_copied) else stringResource(R.string.key_detail_fingerprint_tap_to_copy),
                        style = MaterialTheme.typography.labelMedium,
                        color = if (copiedRecently) Color(0xFF22C55E) else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.clickable(onClick = onShare)
                ) {
                    Icon(
                        imageVector = Icons.Filled.IosShare,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.key_detail_action_share_public_key),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
    }
}

// ── Details section ────────────────────────────────────────────────────

/**
 * Algorithm / Created / Expires / Trust / Drive Sync / Key Server rows.
 * The Trust row is tappable in A4a (renders the chevron and trust
 * badge) but the click routes through onComingSoon — A4b replaces with
 * the real TrustLevelPicker sheet.
 */
@Composable
fun DetailsSection(
    key: PGPKeyEntity,
    onTrustTap: () -> Unit,
    onEditExpiry: (() -> Unit)? = null,
    /** 4.7.0 (item 58, #89): the primary key's usage, as on subkey rows. */
    primaryUsage: Int? = null,
    /** 4.7.0 (item 60, #90): the last key server check's answer. */
    keyServerCheck: com.pgpony.android.data.KeyServerCheckStore.Result? = null
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_details)) {
        DetailRow(label = stringResource(R.string.key_detail_detail_algorithm), value = com.pgpony.android.crypto.KeyAlgorithmLabel.full(key.algorithm, key.fingerprint, key.armoredPublicKey))
        primaryUsage?.let { bits ->
            DetailRow(
                label = stringResource(R.string.key_detail_detail_usage),
                value = SubkeyCapability.displayString(bits)
            )
        }
        DetailRow(
            label = stringResource(R.string.key_detail_detail_format),
            // 4.8.3: a LibrePGP v5 key (64-digit fingerprint, not v6) is not a v4 key.
            // 4.8.4: a v4 primary with a LibrePGP v5 ML-KEM subkey, as GnuPG 2.5 and
            // PGPony's own LibrePGP keys are made, says so; it read as plain v4.
            value = if (key.isV6Key) stringResource(R.string.key_detail_detail_format_v6)
                    else if (key.fingerprint.count { !it.isWhitespace() } == 64) stringResource(R.string.key_detail_detail_format_v5)
                    else if (key.algorithm.name.endsWith("_LIBREPGP")) stringResource(R.string.key_detail_detail_format_v4_v5_subkey)
                    else stringResource(R.string.key_detail_detail_format_v4)
        )
        // §5.5.2 (board t/3): honest storage-level row. Software keystore for
        // every non-card key today; hardware card for card-backed keys. No
        // TEE/StrongBox claim until §5.5.3 actually lands. Secret-bearing keys
        // only (a public-only key has no key material to protect).
        if (key.isKeyPair || key.isCardBacked) {
            DetailRow(
                label = stringResource(R.string.key_detail_detail_storage),
                value = if (key.isCardBacked) stringResource(R.string.key_detail_detail_storage_card)
                        else stringResource(R.string.key_detail_detail_storage_software)
            )
        }
        DetailRow(label = stringResource(R.string.key_detail_detail_created), value = formatDate(key.createdAt))
        ExpiresRow(key = key, onEditExpiry = onEditExpiry)
        // 4.8.0 RC8 (#115): the shown level, and which of your keys raised it
        // when a certification did, so it reads apart from a Verified set by hand.
        // A certification covers one User ID, so name them when not all are.
        val verification = com.pgpony.android.data.CertifiedTrust.verificationFor(key)
        // 4.8.0 RC10 (#115): through a trusted introducer, name the key that
        // certified it and your key at the top of the chain.
        val certifiedLine = verification?.let { v ->
            val only = v.onlyUserIds
            val via = v.introducerFor
            when {
                via == null && only == null ->
                    stringResource(R.string.key_detail_trust_certified_by, v.certifierLabel)
                via == null ->
                    stringResource(R.string.key_detail_trust_certified_by_uids, v.certifierLabel, only.orEmpty().joinToString(", "))
                only == null ->
                    stringResource(R.string.key_detail_trust_certified_by_introducer, v.certifierLabel, via.orEmpty())
                else ->
                    stringResource(R.string.key_detail_trust_certified_by_introducer_uids, v.certifierLabel, via.orEmpty(), only.orEmpty().joinToString(", "))
            }
        }
        TrustLevelRow(
            trust = com.pgpony.android.data.CertifiedTrust.effective(key),
            certifiedLine = certifiedLine,
            onClick = onTrustTap
        )
        if (key.isSynced) {
            DetailRow(label = stringResource(R.string.key_detail_detail_drive_backup), value = stringResource(R.string.key_detail_detail_drive_backup_enabled), icon = Icons.Filled.CloudDone)
        }
        if (key.keyServerUploaded) {
            // 4.6.0 (item 11): say so when local edits have not been uploaded.
            DetailRow(
                label = stringResource(R.string.key_detail_detail_key_server),
                value = stringResource(
                    if (key.hasUnpublishedChanges) R.string.key_detail_detail_key_server_behind
                    else R.string.key_detail_detail_key_server_published
                ),
                icon = Icons.Filled.CloudUpload
            )
        }
        // 3.0.0-KS1 (lukascomer request) — keyserver activity timestamps. Always
        // shown so the user can see status at a glance; "Never" until set.
        DetailRow(
            label = stringResource(R.string.key_detail_last_uploaded_label),
            value = key.lastUploadedAt?.let { formatDate(it) }
                ?: stringResource(R.string.key_detail_timestamp_never),
        )
        // 4.7.0 (item 60, #90): with the answer and the server, kept.
        // 4.8.3 (#90): stacked, so a long list of servers never hides the label.
        StackedDetailRow(
            label = stringResource(R.string.key_detail_last_checked_label),
            value = keyServerCheck?.let { c ->
                stringResource(
                    if (c.found) R.string.key_detail_last_checked_found_format
                    else R.string.key_detail_last_checked_not_found_format,
                    formatDate(c.atMs), c.server
                )
            } ?: key.lastCheckedAt?.let { formatDate(it) }
                ?: stringResource(R.string.key_detail_timestamp_never),
        )
    }
}

@Composable
private fun ExpiresRow(key: PGPKeyEntity, onEditExpiry: (() -> Unit)? = null) {
    val expiresAt = key.expiresAt
    val now = System.currentTimeMillis()
    val color = when {
        expiresAt == null            -> null
        key.isExpired                -> MaterialTheme.colorScheme.error
        (expiresAt - now) / (1000L * 60 * 60 * 24) in 0..30 -> Color(0xFFFBBF24)  // amber
        else                         -> null
    }
    val valueText = if (expiresAt == null) {
        stringResource(R.string.key_detail_detail_expires_never)
    } else {
        formatDate(expiresAt)
    }

    // Editable keys (software pairs + card-backed) get a tappable row with
    // an edit affordance; public-only keys keep the plain read-only row.
    if (onEditExpiry == null) {
        DetailRow(
            label = stringResource(R.string.key_detail_detail_expires),
            value = valueText,
            valueColor = color
        )
        return
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onEditExpiry)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = stringResource(R.string.key_detail_detail_expires),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = valueText,
                style = MaterialTheme.typography.bodyMedium,
                color = color ?: MaterialTheme.colorScheme.onSurfaceVariant
            )
            Icon(
                imageVector = Icons.Filled.Edit,
                contentDescription = stringResource(R.string.key_detail_expiry_edit),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

@Composable
private fun TrustLevelRow(trust: TrustLevel, certifiedLine: String? = null, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = stringResource(R.string.key_detail_trust_level_label),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            // 4.8.0 RC8 (#115): Verified because your own Ultimate key certified it.
            if (certifiedLine != null) {
                Text(
                    text = certifiedLine,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            TrustBadge(trust)
            Text(
                text = trust.localizedName(),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "›",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

// ── Contact section ────────────────────────────────────────────────────

/**
 * Read-only display in A4a:
 *   • If contact is linked → show linked-contact name + checkmark
 *     + an "Unlink" stub that routes through onComingSoon
 *   • If no contact linked → "Link to Contact" CTA stub
 *     + "Auto-match by email" stub when email is present
 */
@Composable
fun ContactSection(
    key: PGPKeyEntity,
    onComingSoon: (String) -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_contact)) {
        if (!key.contactName.isNullOrBlank() && key.contactId != null) {
            // Linked
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .background(Color(0xFF6366F1)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = key.initials,
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = key.contactName,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = stringResource(R.string.key_detail_contact_linked),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Icon(
                    imageVector = Icons.Filled.CheckCircle,
                    contentDescription = stringResource(R.string.key_detail_contact_linked_cd),
                    tint = Color(0xFF22C55E),
                    modifier = Modifier.size(20.dp)
                )
            }
            ActionRow(
                icon = Icons.Filled.Cancel,
                label = stringResource(R.string.key_detail_action_unlink_contact),
                tint = MaterialTheme.colorScheme.error,
                onClick = { onComingSoon(KeyDetailActionIds.UNLINK_CONTACT) }
            )
        } else {
            ActionRow(
                icon = Icons.Filled.PersonAdd,
                label = stringResource(R.string.key_detail_action_link_contact),
                onClick = { onComingSoon(KeyDetailActionIds.LINK_CONTACT) }
            )
            if (key.userEmail.isNotBlank()) {
                ActionRow(
                    icon = Icons.Filled.Star,
                    label = stringResource(R.string.key_detail_action_auto_match_email),
                    onClick = { onComingSoon(KeyDetailActionIds.AUTO_MATCH_EMAIL) }
                )
            }
        }
    }
}

// ── Notes section ──────────────────────────────────────────────────────

/**
 * Read-only display in A4a. If notes exist, render them; otherwise show
 * a "Add notes..." stub that routes through onComingSoon. A4b adds the
 * actual editor (likely a TextField in a ModalBottomSheet).
 */
@Composable
fun NotesSection(
    key: PGPKeyEntity,
    onComingSoon: (String) -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_notes)) {
        val notes = key.notes
        if (!notes.isNullOrBlank()) {
            Text(
                text = notes,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
            )
            // Phase A4b: pencil icon now that Edit is wired
            ActionRow(
                icon = Icons.Filled.Edit,
                label = stringResource(R.string.key_detail_action_edit_notes),
                onClick = { onComingSoon(KeyDetailActionIds.EDIT_NOTES) }
            )
        } else {
            // Phase A4b: pencil icon now that Add is wired
            ActionRow(
                icon = Icons.Filled.Edit,
                label = stringResource(R.string.key_detail_action_add_notes),
                onClick = { onComingSoon(KeyDetailActionIds.ADD_NOTES) }
            )
        }
    }
}

// ── QR section ────────────────────────────────────────────────────────

@Composable
fun QRSection(onShowQR: () -> Unit) {
    SectionGroup {
        ActionRow(
            icon = Icons.Filled.QrCode,
            label = stringResource(R.string.key_detail_action_show_qr_code),
            onClick = onShowQR
        )
    }
}

// ── Actions section ────────────────────────────────────────────────────

/**
 * Share Public Key (always), Export Private Key (key pairs only),
 * Set as Default (key pairs not yet default), Upload to Key Server
 * (key pairs not yet uploaded). All stubbed in A4a — A4b wires each
 * to its real implementation.
 */
@Composable
fun ActionsSection(
    key: PGPKeyEntity,
    onComingSoon: (String) -> Unit,
    // 4.0.0 Phase 2 — inline spinner flags for the two keyserver rows.
    // Defaulted so previews and older call sites compile unchanged.
    isCheckingKeyServer: Boolean = false,
    isRefreshingFromKeyServer: Boolean = false
) {
    SectionGroup {
        ActionRow(
            icon = Icons.Filled.IosShare,
            label = stringResource(R.string.key_detail_action_share_public_key),
            onClick = { onComingSoon(KeyDetailActionIds.SHARE_PUBLIC_KEY) }
        )
        if (key.isCardBacked) {
            ActionRow(
                icon = Icons.Filled.Password,
                label = stringResource(R.string.key_detail_action_change_card_pin),
                onClick = { onComingSoon(KeyDetailActionIds.CHANGE_CARD_PIN) }
            )
        }
        if (key.isKeyPair) {
            ActionRow(
                icon = Icons.Filled.VpnKey,
                label = stringResource(R.string.key_detail_action_export_private_key),
                tint = Color(0xFFF59E0B),  // #45: yellow warning — sensitive action
                onClick = { onComingSoon(KeyDetailActionIds.EXPORT_PRIVATE_KEY) }
            )
        }
        // §1.1 (#26): software key pairs only. Card keys change the passphrase
        // on the card (the CHANGE_CARD_PIN row above). Composite ML-DSA signing
        // keys (RC4) re-protect their raw-bytes secret through CompositeKeyFacade.
        if (key.isKeyPair && !key.isCardBacked) {
            ActionRow(
                icon = Icons.Filled.Password,
                label = stringResource(R.string.key_detail_action_change_passphrase),
                onClick = { onComingSoon(KeyDetailActionIds.CHANGE_PASSPHRASE) }
            )
        }
        if (key.isKeyPair && !key.isDefault) {
            ActionRow(
                icon = Icons.Filled.Star,
                label = stringResource(R.string.key_detail_action_set_as_default),
                onClick = { onComingSoon(KeyDetailActionIds.SET_AS_DEFAULT) }
            )
        }
        // 4.6.0 (item 9): offered after the first upload too, as an update.
        if (key.isKeyPair && !com.pgpony.android.network.OfflineMode.enabled) {
            ActionRow(
                icon = Icons.Filled.CloudUpload,
                label = stringResource(
                    if (key.keyServerUploaded) R.string.key_detail_action_update_key_servers
                    else R.string.key_detail_action_upload_to_key_server
                ),
                onClick = { onComingSoon(KeyDetailActionIds.UPLOAD_TO_KEY_SERVER) }
            )
        }
        // RC1 offline switch: keyserver check/refresh hidden while offline.
        if (!com.pgpony.android.network.OfflineMode.enabled) {
        // 3.0.0-KS1 (lukascomer request) — look this key up on a keyserver and
        // stamp "Last checked". Available for any key (read-only lookup).
        // 4.0.0 Phase 2 — gains the inline spinner the KS1 state flag
        // always intended (isCheckingKeyServer finally reaches the row).
        ActionRow(
            icon = Icons.Filled.CloudDownload,
            label = stringResource(R.string.key_detail_action_check_key_server),
            enabled = !isCheckingKeyServer,
            trailing = if (isCheckingKeyServer) ({ ActionRowSpinner() }) else null,
            onClick = { onComingSoon(KeyDetailActionIds.CHECK_KEY_SERVER) }
        )
        // 4.0.0 Phase 2 (iOS v7.1.1 F5) — re-fetch this key's material
        // from the keyserver and merge it into this row (public keys and
        // key pairs alike). Fingerprint-verified before anything is
        // written; a revoked upstream copy applies the revocation here.
        ActionRow(
            icon = Icons.Filled.Sync,
            label = stringResource(R.string.key_detail_action_refresh_key_server),
            enabled = !isRefreshingFromKeyServer,
            trailing = if (isRefreshingFromKeyServer) ({ ActionRowSpinner() }) else null,
            onClick = { onComingSoon(KeyDetailActionIds.REFRESH_KEY_SERVER) }
        )
        }
    }
}

// ── User IDs (4.0.0 Phase 2 · iOS v7.1.1 F4) ──────────────────────────

/**
 * Every tag-13 User ID on the key, in ring order, with a PRIMARY
 * capsule on the identity the row displays. The screen renders this
 * only when the key carries more than one ID — a single ID is already
 * the header above. Read-only, matching iOS 7.1.1.
 */
@Composable
fun UserIdsSection(
    userIds: List<KeyUserIdInfo>,
    canEdit: Boolean = false,
    onMakePrimary: ((String) -> Unit)? = null,
    onRevoke: ((String) -> Unit)? = null,
    onRemove: ((String) -> Unit)? = null,
    onAddUserId: (() -> Unit)? = null,
    onCopyEmail: ((String) -> Unit)? = null,
    // 4.7.0 (item 31, #79): who certified each User ID.
    certifications: List<com.pgpony.android.data.repository.KeyRepository.CertificationRow> = emptyList(),
    onRevokeCertification: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)? = null,
    // 4.7.0 (item 61, #88): look up a certifier whose key is not here.
    onLookUpCertifier: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)? = null
) {
    SectionGroup(title = stringResource(R.string.key_detail_userids_title)) {
        userIds.forEach { uid ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = uid.name.ifEmpty { uid.email },
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    if (uid.isPrimary) {
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.key_detail_userids_primary).uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                            modifier = Modifier
                                .background(Color(0xFF8B5CF6), RoundedCornerShape(999.dp))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                    if (uid.weakHash) {
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.key_detail_userid_weak_hash_badge).uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = Color.Black,
                            modifier = Modifier
                                .background(Color(0xFFF59E0B), RoundedCornerShape(999.dp))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                    if (uid.isRevoked) {
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.key_card_revoked_badge).uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onError,
                            modifier = Modifier
                                .background(MaterialTheme.colorScheme.error, RoundedCornerShape(999.dp))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                }
                if (uid.weakHash) {
                    // 4.7.0 (item 27, #67).
                    Text(
                        text = stringResource(R.string.key_detail_userid_weak_hash_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (uid.email.isNotEmpty() && uid.name.isNotEmpty()) {
                    // #45: tap the email to copy it.
                    CopyableEmailRow(
                        email = uid.email,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        onCopy = onCopyEmail
                    )
                }
                key(uid.raw) {
                    CertificationList(
                        rows = certifications.filter { it.certification.userId == uid.raw },
                        onRevoke = onRevokeCertification,
                        onLookUp = onLookUpCertifier
                    )
                }
                if (canEdit && !uid.isRevoked) {
                    // #76: Revoke and Remove come first so they sit in the same place on
                    // every row; Make Primary, shown only on non-primary rows, goes last.
                    Row(modifier = Modifier.padding(top = 4.dp)) {
                        if (onRevoke != null) {
                            TextButton(onClick = { onRevoke(uid.raw) }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                                Text(
                                    stringResource(R.string.key_detail_userids_revoke),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                        if (onRemove != null && userIds.size > 1) {
                            TextButton(onClick = { onRemove(uid.raw) }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                                Text(
                                    stringResource(R.string.key_detail_userids_remove),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                        if (!uid.isPrimary && onMakePrimary != null) {
                            TextButton(onClick = { onMakePrimary(uid.raw) }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                                Text(stringResource(R.string.key_detail_userids_make_primary), style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }
        }
        if (canEdit && onAddUserId != null) {
            TextButton(
                onClick = onAddUserId,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(stringResource(R.string.key_detail_userids_add_action))
            }
        }
    }
}

/** How many certifications a User ID shows before "Show all" (4.7.0, item 45, #85). */
internal const val CERTIFICATIONS_SHOWN = 3

/**
 * The order a User ID's certifications are listed in: your own first, then
 * the ones that verify and are current, each group in stored order, so the
 * first [CERTIFICATIONS_SHOWN] are the ones most worth seeing.
 */
internal fun <T> orderCertifications(rows: List<T>, isMine: (T) -> Boolean, isGood: (T) -> Boolean): List<T> =
    rows.withIndex()
        .sortedWith(compareBy({ if (isMine(it.value)) 0 else 1 }, { if (isGood(it.value)) 0 else 1 }, { it.index }))
        .map { it.value }

private fun certificationIsGood(row: com.pgpony.android.data.repository.KeyRepository.CertificationRow): Boolean {
    val c = row.certification
    return c.status == com.pgpony.android.crypto.CertificationService.Status.VERIFIED && !c.revoked &&
        !c.expiredAt(System.currentTimeMillis())
}

/**
 * 4.7.0 (item 45, #85): a widely certified key (the F-Droid one) listed every
 * certification before the rest of Key Details. Each User ID now shows the
 * first [CERTIFICATIONS_SHOWN], then a row that expands the rest in place and
 * collapses them again.
 */
@Composable
private fun CertificationList(
    rows: List<com.pgpony.android.data.repository.KeyRepository.CertificationRow>,
    onRevoke: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)?,
    onLookUp: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)? = null
) {
    if (rows.isEmpty()) return
    var expanded by rememberSaveable { mutableStateOf(false) }
    val ordered = orderCertifications(rows, { it.isMine }, ::certificationIsGood)
    val shown = if (expanded || ordered.size <= CERTIFICATIONS_SHOWN) ordered else ordered.take(CERTIFICATIONS_SHOWN)
    shown.forEach { row -> CertificationLine(row = row, onRevoke = onRevoke, onLookUp = onLookUp) }
    if (ordered.size > CERTIFICATIONS_SHOWN) {
        TextButton(
            onClick = { expanded = !expanded },
            contentPadding = PaddingValues(horizontal = 8.dp)
        ) {
            Text(
                text = if (expanded) {
                    stringResource(R.string.key_detail_cert_show_fewer)
                } else {
                    pluralStringResource(R.plurals.key_detail_cert_show_all, ordered.size, ordered.size)
                },
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}

/**
 * 4.7.0 (item 31, #79): one certification of a User ID: who made it (their
 * name when the key is in the keyring), the level, and whether it is local,
 * revoked, expired or fails to verify. Your own get a Revoke action.
 */
@Composable
private fun CertificationLine(
    row: com.pgpony.android.data.repository.KeyRepository.CertificationRow,
    onRevoke: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)?,
    onLookUp: ((com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit)? = null
) {
    val c = row.certification
    // 4.7.0 (item 31, #79): a known certifier shows its short fingerprint
    // after the name, so two certifications from keys with the same name
    // (an old key and its successor) can be told apart.
    val who = row.issuer?.let { issuer ->
        val name = issuer.userName.ifBlank { issuer.userEmail }
        if (name.isBlank()) issuer.shortFingerprint else "$name \u00B7 ${issuer.shortFingerprint}"
    }
        ?: stringResource(
            R.string.key_detail_cert_unknown_issuer,
            (c.issuerFingerprint?.takeLast(16) ?: String.format("%016X", c.issuerKeyId)).takeLast(8)
        )
    val notes = buildList {
        add(certifyLevelLabel(c.level))
        // 4.7.0 (item 59, #79): a trust signature (gpg tsign) says the
        // certifier also trusts this key to introduce others.
        c.trustDepth?.let { depth ->
            val amount = c.trustAmount ?: 0
            add(
                when {
                    amount >= 120 -> stringResource(R.string.key_detail_cert_trust_full, depth)
                    amount >= 60 -> stringResource(R.string.key_detail_cert_trust_partial, depth)
                    else -> stringResource(R.string.key_detail_cert_trust_amount, amount, depth)
                }
            )
            if (c.trustLimited) add(stringResource(R.string.key_detail_cert_trust_limited))
        }
        if (!c.exportable) add(stringResource(R.string.key_detail_cert_local))
        if (c.revoked) add(stringResource(R.string.key_detail_cert_revoked))
        if (c.expiredAt(System.currentTimeMillis())) add(stringResource(R.string.key_detail_cert_expired))
        if (c.status == com.pgpony.android.crypto.CertificationService.Status.FAILED) {
            add(stringResource(R.string.key_detail_cert_failed))
        }
    }
    val good = certificationIsGood(row)
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 2.dp)) {
        Icon(
            imageVector = if (good) Icons.Filled.Verified else Icons.Filled.Info,
            contentDescription = null,
            tint = if (good) Color(0xFF22C55E) else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(14.dp)
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = stringResource(R.string.key_detail_cert_by, who) + " (" + notes.joinToString(", ") + ")",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f)
        )
        // 4.7.0 (item 61, #88): a certifier whose key is not in the keyring.
        if (row.issuer == null && onLookUp != null) {
            TextButton(onClick = { onLookUp(row) }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                Text(stringResource(R.string.key_detail_cert_look_up), style = MaterialTheme.typography.labelMedium)
            }
        }
        if (row.isMine && !c.revoked && onRevoke != null) {
            TextButton(onClick = { onRevoke(row) }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                Text(
                    stringResource(R.string.key_detail_userids_revoke),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

/**
 * 4.2.0 RC3 workstream G (§11.2) — read-only list of every subkey under
 * this primary. Same per-row shape as [UserIdsSection]: a title line
 * (algorithm + capabilities), then key ID and created/expires detail,
 * then badges for card-backed and revoked when applicable. Rendered
 * only when non-empty, same convention KeyDetailScreen already uses
 * for [UserIdsSection].
 */
@Composable
fun SubkeysSection(
    subkeys: List<SubkeyDisplayInfo>,
    canAddSubkey: Boolean = false,
    onAddSubkey: (() -> Unit)? = null,
    // item 16 (#54): per-subkey manage actions. Shown on software key pairs
    // only (same gating as Add Subkey); card-backed subkeys never get a menu.
    canManageSubkeys: Boolean = false,
    onRevokeSubkey: ((SubkeyDisplayInfo) -> Unit)? = null,
    onRemoveSubkey: ((SubkeyDisplayInfo) -> Unit)? = null,
    // 4.7.0 (item 53, #86): change one subkey's expiry.
    onChangeSubkeyExpiry: ((SubkeyDisplayInfo) -> Unit)? = null,
    // 4.7.0 (item 57, #91): tap a subkey's key ID to copy it.
    onCopyKeyId: ((String) -> Unit)? = null,
    // 4.7.0 (item 34, #43): on a key generated on a card the signing key is the
    // primary itself, so the list of subkeys alone showed only the encryption
    // key; this line says where the primary is.
    primaryOnCard: Boolean = false,
    // 4.8.0 (#71): the primary signs on the security key, so its subkeys get the
    // manage menu even though their secrets are on the card too. A signing
    // subkey's expiry stays out: its back-signature needs the subkey's secret.
    cardPrimary: Boolean = false
) {
    SectionGroup(title = stringResource(R.string.key_detail_subkeys_title)) {
        if (primaryOnCard) {
            Text(
                text = stringResource(R.string.key_detail_primary_on_card),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
            )
        }
        subkeys.forEachIndexed { index, sub ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = sub.algorithmLabel,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = SubkeyCapability.displayString(sub.capabilities),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    // A signing subkey's new binding needs a back-signature made
                    // by the subkey, so its secret has to be on this phone.
                    val canChangeExpiry = onChangeSubkeyExpiry != null && sub.expiryEditable && !sub.isRevoked &&
                        ((sub.capabilities and 0x02) == 0 ||
                            (!cardPrimary && sub.secretLocation == com.pgpony.android.crypto.SubkeyAdmission.SecretLocation.ON_DEVICE))
                    // 4.8.6: Remove is offered per subkey; its secret must be on
                    // this phone (or an offline stub), never on the card.
                    val removableLocation =
                        sub.secretLocation == com.pgpony.android.crypto.SubkeyAdmission.SecretLocation.ON_DEVICE ||
                            sub.secretLocation == com.pgpony.android.crypto.SubkeyAdmission.SecretLocation.OFFLINE_STUB
                    val removeAction: ((SubkeyDisplayInfo) -> Unit)? = onRemoveSubkey?.takeIf { removableLocation }
                    if (canManageSubkeys &&
                        (removeAction != null || (onRevokeSubkey != null && !sub.isRevoked) || canChangeExpiry)
                    ) {
                        Spacer(modifier = Modifier.weight(1f))
                        var menuOpen by remember { mutableStateOf(false) }
                        Box {
                            IconButton(onClick = { menuOpen = true }) {
                                Icon(
                                    imageVector = Icons.Default.MoreVert,
                                    contentDescription = stringResource(R.string.key_detail_subkey_more_actions)
                                )
                            }
                            DropdownMenu(
                                expanded = menuOpen,
                                onDismissRequest = { menuOpen = false }
                            ) {
                                if (canChangeExpiry) {
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.key_detail_subkey_change_expiry)) },
                                        onClick = {
                                            menuOpen = false
                                            onChangeSubkeyExpiry?.invoke(sub)
                                        }
                                    )
                                }
                                if (onRevokeSubkey != null && !sub.isRevoked) {
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.key_detail_subkey_revoke_action)) },
                                        onClick = {
                                            menuOpen = false
                                            onRevokeSubkey(sub)
                                        }
                                    )
                                }
                                if (removeAction != null) {
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.key_detail_subkey_remove_action)) },
                                        onClick = {
                                            menuOpen = false
                                            removeAction(sub)
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = if (onCopyKeyId != null) Modifier.clickable { onCopyKeyId(sub.keyId) } else Modifier
                ) {
                    val idColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                    Text(
                        text = stringResource(R.string.key_detail_subkeys_key_id_format, sub.keyId),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = idColor
                    )
                    if (onCopyKeyId != null) {
                        Spacer(modifier = Modifier.width(4.dp))
                        Icon(
                            imageVector = Icons.Filled.ContentCopy,
                            contentDescription = stringResource(R.string.key_detail_copy_key_id_cd),
                            tint = idColor,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
                val expiryText = sub.expiresAt?.let {
                    stringResource(R.string.key_detail_subkeys_created_expires_format, formatDate(sub.createdAt), formatDate(it))
                } ?: stringResource(R.string.key_detail_subkeys_created_no_expiry_format, formatDate(sub.createdAt))
                Text(
                    text = expiryText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                // 4.7.0 (item 40, #82): where the secret is and, when the subkey
                // is not usable, why, on one line. A public key shows only why.
                val locationText = sub.secretLocation?.let { stringResource(SubkeyRows.secretLocationRes(it)) }
                val issueText = sub.issue?.let { stringResource(SubkeyRows.issueRes(it)) }
                if (locationText != null || issueText != null) {
                    val errorColor = MaterialTheme.colorScheme.error
                    Text(
                        text = buildAnnotatedString {
                            if (locationText != null) append(locationText)
                            if (locationText != null && issueText != null) append(" · ")
                            if (issueText != null) withStyle(SpanStyle(color = errorColor)) { append(issueText) }
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (sub.isCardBacked || sub.isRevoked) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Row {
                        if (sub.isCardBacked) {
                            Text(
                                text = stringResource(R.string.key_detail_subkeys_card_backed_badge).uppercase(),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                                modifier = Modifier
                                    .background(Color(0xFF6366F1), RoundedCornerShape(999.dp))
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                            if (sub.isRevoked) Spacer(modifier = Modifier.width(6.dp))
                        }
                        if (sub.isRevoked) {
                            Text(
                                text = stringResource(R.string.key_card_revoked_badge).uppercase(),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onError,
                                modifier = Modifier
                                    .background(MaterialTheme.colorScheme.error, RoundedCornerShape(999.dp))
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                }
                if (index != subkeys.lastIndex) {
                    Spacer(modifier = Modifier.height(4.dp))
                }
            }
        }
        if (canAddSubkey && onAddSubkey != null) {
            TextButton(
                onClick = onAddSubkey,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(stringResource(R.string.key_detail_subkeys_add_action))
            }
        }
    }
}

/**
 * §5.6.7 (Play review) — human-readable notations (name=value) carried on
 * the primary UID's self-cert. Read-only list here; the Edit action opens
 * EditNotationsSheet. Only software key pairs can edit, since a save
 * re-signs the self-cert. When empty but editable the section still
 * renders so there is an entry point to add the first notation.
 */
@Composable
fun NotationsSection(
    notations: List<UserIdService.Notation>,
    canEdit: Boolean = false,
    onEdit: (() -> Unit)? = null
) {
    if (notations.isEmpty() && !canEdit) return
    SectionGroup(title = stringResource(R.string.key_detail_notations_title)) {
        if (notations.isEmpty()) {
            Text(
                text = stringResource(R.string.key_detail_notations_empty),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
            )
        } else {
            notations.forEach { n ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = n.name,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = n.value,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }
        if (canEdit && onEdit != null) {
            TextButton(
                onClick = onEdit,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(stringResource(R.string.key_detail_notations_edit_action))
            }
        }
    }
}

// ── Danger Zone ────────────────────────────────────────────────────────

/**
 * Revoke Key (key pairs only — needs private key for revocation cert)
 * and Delete Key.
 *
 * Phase A6: when [key].isRevoked is true, "Revoke Key…" disappears
 * (already revoked) and is replaced by "Export Revocation Certificate"
 * so the user can share the cert with anyone holding their old public
 * key. Delete Key is always available regardless of revocation state.
 */
@Composable
fun DangerZoneSection(
    key: PGPKeyEntity,
    onComingSoon: (String) -> Unit
) {
    SectionGroup {
        if (key.isKeyPair) {
            if (key.isRevoked) {
                // Phase A6 — post-revocation: surface re-export of the
                // stored cert so the user can share it with contacts
                // still holding their pre-revocation public key. Uses
                // a non-error tint since this is a benign read-only
                // action, not a destructive one.
                ActionRow(
                    icon = Icons.Filled.IosShare,
                    label = stringResource(R.string.key_detail_action_export_revocation_cert),
                    onClick = { onComingSoon(KeyDetailActionIds.EXPORT_REVOCATION_CERT) }
                )
            } else {
                ActionRow(
                    icon = Icons.Filled.Report,
                    label = stringResource(R.string.key_detail_action_revoke_key),
                    tint = MaterialTheme.colorScheme.error,
                    onClick = { onComingSoon(KeyDetailActionIds.REVOKE_KEY) }
                )
            }
        }
        ActionRow(
            icon = Icons.Filled.Delete,
            label = stringResource(R.string.key_detail_action_delete_key),
            tint = MaterialTheme.colorScheme.error,
            onClick = { onComingSoon(KeyDetailActionIds.DELETE_KEY) }
        )
    }
}

// ── Phase A6: Revoked banner ──────────────────────────────────────────

/**
 * 4.7.0 (item 22): shown on a key pair whose primary is a stub. The subkeys
 * stored here keep working; the edits that need the
 * primary (User IDs, subkeys, expiry, revoking the key) are hidden, and this
 * says where to make them instead.
 */
/**
 * 4.7.0 (item 54, #71): a security key scanned with no matching key in the
 * keyring. A card holds the private keys but not the certificate (User IDs and
 * self-signatures), so nothing can sign or decrypt with it until the public key
 * is imported; the import pairs it with this row.
 */
@Composable
fun CardNeedsPublicKeyBanner() {
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Filled.Key,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.key_detail_card_no_cert_title),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
                Text(
                    text = stringResource(R.string.key_detail_card_no_cert_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
            }
        }
    }
}

@Composable
fun OfflinePrimaryBanner(onCard: Boolean) {
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Filled.Key,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.key_detail_offline_primary_title),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
                Text(
                    text = stringResource(
                        if (onCard) R.string.key_detail_offline_primary_body_card
                        else R.string.key_detail_offline_primary_body
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
            }
        }
    }
}

/**
 * Red banner shown directly below the header on a revoked key. Rendered
 * by LoadedBody (or whichever screen-level Composable owns section
 * order) when [key].isRevoked is true. Three pieces of info:
 *   • "REVOKED" label (eyebrow text in red)
 *   • Revoked-on date (epoch ms → formatted via the same date formatter
 *     used elsewhere in this file)
 *   • Reason — pulled from the enum's displayName, falls back to
 *     "No reason specified" if the field is null (pre-cached cert case
 *     where the user hasn't revoked through the UI but somehow the flag
 *     got set; defensive).
 *
 * Banner is non-interactive — it's a status surface, not a CTA. The
 * "Export Revocation Certificate" action that lets users re-share lives
 * in Danger Zone (above), keeping the banner visually clean.
 */
@Composable
fun RevokedBanner(key: PGPKeyEntity) {
    if (!key.isRevoked) return
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.errorContainer,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Filled.Report,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.key_detail_revoked_badge),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.error
                )
                val revokedDate = key.revokedAt?.let { formatDate(it) }
                Text(
                    text = if (revokedDate != null) stringResource(R.string.key_detail_revoked_on_format, revokedDate) else stringResource(R.string.key_detail_revoked_label),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                Text(
                    text = key.revocationReason?.localizedName() ?: stringResource(R.string.key_detail_revoked_no_reason),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    // Advisory — explains the practical implication of
                    // being revoked. Helps users understand why the key
                    // disappeared from recipient pickers.
                    text = stringResource(R.string.key_detail_revoked_explainer),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer.copy(alpha = 0.85f)
                )
            }
        }
    }
}

// ── 4.7.0 (item 46, #82): Use for signing ─────────────────────────────

/**
 * 4.7.0 (item 46, #82): Use for signing. A key pair with more than one valid
 * signing key signs with the newest valid subkey (item 39); here its owner
 * can choose one instead, so signatures stay the same after a new subkey is
 * added. The choice holds while that subkey is a valid signer, and signing
 * goes back to the automatic pick once it expires or is revoked.
 */
@Composable
fun SigningSubkeySection(
    choices: List<com.pgpony.android.crypto.SigningKeyOption>,
    pinnedFingerprint: String?,
    onPick: (String?) -> Unit
) = SubkeyChoiceSection(
    title = stringResource(R.string.key_detail_signing_subkey_title),
    help = stringResource(R.string.key_detail_signing_subkey_help),
    pinUnusable = stringResource(R.string.key_detail_signing_subkey_pin_unusable),
    choices = choices,
    pinnedFingerprint = pinnedFingerprint,
    onPick = onPick
)

/**
 * 4.8.4 (item 5, #124): Use for SSH. SSH uses the newest usable
 * authentication subkey unless one is chosen here; the choice holds while
 * that subkey is usable, then SSH goes back to the automatic pick.
 */
@Composable
fun SshSubkeySection(
    choices: List<com.pgpony.android.crypto.SigningKeyOption>,
    pinnedFingerprint: String?,
    onPick: (String?) -> Unit
) = SubkeyChoiceSection(
    title = stringResource(R.string.key_detail_ssh_subkey_title),
    help = stringResource(R.string.key_detail_ssh_subkey_help),
    pinUnusable = stringResource(R.string.key_detail_ssh_subkey_pin_unusable),
    choices = choices,
    pinnedFingerprint = pinnedFingerprint,
    onPick = onPick
)

/** The chooser Use for signing and Use for SSH share (4.8.4 split it out). */
@Composable
private fun SubkeyChoiceSection(
    title: String,
    help: String,
    pinUnusable: String,
    choices: List<com.pgpony.android.crypto.SigningKeyOption>,
    pinnedFingerprint: String?,
    onPick: (String?) -> Unit
) {
    SectionGroup(title = title) {
        Text(
            text = help,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 8.dp)
        )
        val pinned = pinnedFingerprint?.let { fp -> choices.firstOrNull { it.fingerprint.equals(fp, ignoreCase = true) } }
        if (pinnedFingerprint != null && pinned == null) {
            Text(
                text = pinUnusable,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(bottom = 8.dp)
            )
        }
        val automatic = choices.firstOrNull()
        val automaticLabel = automatic?.let {
            stringResource(R.string.key_detail_signing_subkey_automatic_format, signingOptionLabel(it))
        } ?: stringResource(R.string.key_detail_signing_subkey_automatic)
        var menuOpen by remember { mutableStateOf(false) }
        Box {
            OutlinedButton(
                onClick = { menuOpen = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = pinned?.let { signingOptionLabel(it) } ?: automaticLabel,
                    maxLines = 2,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(
                expanded = menuOpen,
                onDismissRequest = { menuOpen = false }
            ) {
                DropdownMenuItem(
                    text = { Text(automaticLabel) },
                    onClick = { onPick(null); menuOpen = false }
                )
                choices.forEach { option ->
                    DropdownMenuItem(
                        text = { Text(signingOptionLabel(option)) },
                        onClick = { onPick(option.fingerprint); menuOpen = false }
                    )
                }
            }
        }
    }
}

/** "Subkey 9F1DAF9D9070430F, RSA 3072, created 5 Feb 2025", or the primary's line. */
@Composable
private fun signingOptionLabel(option: com.pgpony.android.crypto.SigningKeyOption): String =
    if (option.isPrimary) {
        stringResource(R.string.key_detail_signing_subkey_primary_format, option.keyIdHex, option.algorithmLabel)
    } else {
        stringResource(
            R.string.key_detail_signing_subkey_option_format,
            option.keyIdHex, option.algorithmLabel, formatDate(option.createdAt)
        )
    }

// ── Date formatter ────────────────────────────────────────────────────

/** "Jan 5, 2026" in English; 4.6.2: the medium date style of the user's locale. */
private fun formatDate(epochMillis: Long): String {
    val fmt = java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM, Locale.getDefault())
    return fmt.format(Date(epochMillis))
}

// ── RC3 §N (#34): decryption fallbacks ─────────────────────────────────
//
// Reorderable, off-by-default toggle list of the user's OTHER private
// keys. Enabled rows show up/down arrows for trial order (arrow-based
// reorder rather than drag: same outcome as KeyringViewModel.moveManual
// with far less gesture plumbing inside a LazyColumn item). All state
// changes go through the ViewModel, which persists to the fallback_keys
// table on every change.
@Composable
fun FallbackKeysSection(
    rows: List<FallbackKeyChoice>,
    strictMode: Boolean,
    onToggle: (String) -> Unit,
    onMove: (String, Int) -> Unit,
    onStrictModeChange: (Boolean) -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_fallbacks)) {
        Text(
            text = stringResource(R.string.key_detail_fallbacks_explainer),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 8.dp)
        )
        if (rows.isEmpty()) {
            Text(
                text = stringResource(R.string.key_detail_fallbacks_none),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            // RC4 O3 (#34): strict mode — drop the remaining-keys net.
            // Only offered when there ARE other keys; with no fallback
            // candidates the switch would only be a foot-gun.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .toggleable(value = strictMode, role = Role.Switch, onValueChange = onStrictModeChange)
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        stringResource(R.string.key_detail_fallbacks_strict_title),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        stringResource(R.string.key_detail_fallbacks_strict_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = strictMode,
                    onCheckedChange = null,
                    modifier = Modifier.minimumInteractiveComponentSize()
                )
            }
        }
        val enabledCount = rows.count { it.enabled }
        rows.forEachIndexed { index, row ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .toggleable(
                        value = row.enabled,
                        role = Role.Switch,
                        onValueChange = { onToggle(row.key.fingerprint) }
                    )
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(
                    checked = row.enabled,
                    onCheckedChange = null,
                    modifier = Modifier.minimumInteractiveComponentSize()
                )
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        row.key.userName.ifBlank { row.key.userEmail.ifBlank { row.key.shortFingerprint } },
                        style = MaterialTheme.typography.bodyMedium
                    )
                    // RC4 O2 (#34, EmanuelLoos): several keys often carry the
                    // same name, so the second line carries email + short
                    // fingerprint rather than the fingerprint alone.
                    val fallbackDetailLine = if (
                        row.key.userEmail.isNotBlank() && row.key.userEmail != row.key.userName
                    ) {
                        "${row.key.userEmail} · ${row.key.shortFingerprint}"
                    } else {
                        row.key.shortFingerprint
                    }
                    Text(
                        fallbackDetailLine,
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (row.enabled) {
                    IconButton(
                        onClick = { onMove(row.key.fingerprint, -1) },
                        enabled = index > 0
                    ) {
                        Icon(
                            Icons.Filled.KeyboardArrowUp,
                            contentDescription = stringResource(R.string.key_detail_fallbacks_move_up)
                        )
                    }
                    IconButton(
                        onClick = { onMove(row.key.fingerprint, 1) },
                        enabled = index < enabledCount - 1
                    ) {
                        Icon(
                            Icons.Filled.KeyboardArrowDown,
                            contentDescription = stringResource(R.string.key_detail_fallbacks_move_down)
                        )
                    }
                }
            }
        }
    }
}

// ── RC3 §N (#34): backwards-compatible signing defaults ────────────────
//
// Three per-key pickers, each defaulting to the open key ("Sign as this
// key"). The row consulted at sign time belongs to the key that would
// otherwise sign — see EncryptDecryptViewModel.resolveEffectiveSigner.
@Composable
fun SigningDefaultsSection(
    openKey: PGPKeyEntity,
    defaults: com.pgpony.android.data.SigningDefaultsEntity?,
    choices: List<PGPKeyEntity>,
    onPick: (slot: Int, fingerprint: String?) -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_signing_defaults)) {
        Text(
            text = stringResource(R.string.key_detail_signing_defaults_explainer),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 8.dp)
        )
        val slots = listOf(
            Triple(0, stringResource(R.string.key_detail_signing_default_pqc), defaults?.pqcSignerFingerprint),
            Triple(1, stringResource(R.string.key_detail_signing_default_classical), defaults?.classicalSignerFingerprint),
            Triple(2, stringResource(R.string.key_detail_signing_default_sign_only), defaults?.signOnlySignerFingerprint)
        )
        slots.forEach { (slot, label, currentFp) ->
            var menuOpen by remember { mutableStateOf(false) }
            val current = currentFp?.let { fp -> choices.firstOrNull { it.fingerprint == fp } }
            Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Text(label, style = MaterialTheme.typography.labelLarge)
                Box {
                    OutlinedButton(
                        onClick = { menuOpen = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        // RC4 O2 (#34, EmanuelLoos): his menu read "Emanuel
                        // Loos / Emanuel Loos" — the short fingerprint is the
                        // only reliable discriminator between same-identity
                        // keys, so it rides along everywhere a key is named.
                        Text(
                            text = current?.let {
                                val label = it.userName.ifBlank { it.userEmail.ifBlank { it.shortFingerprint } }
                                "$label (${it.shortFingerprint})"
                            } ?: stringResource(R.string.key_detail_signing_default_self),
                            maxLines = 1,
                            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(
                        expanded = menuOpen,
                        onDismissRequest = { menuOpen = false }
                    ) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.key_detail_signing_default_self)) },
                            onClick = { onPick(slot, null); menuOpen = false }
                        )
                        choices.filter { it.fingerprint != openKey.fingerprint }.forEach { k ->
                            DropdownMenuItem(
                                text = {
                                    val entryLabel = k.userName.ifBlank { k.userEmail.ifBlank { k.shortFingerprint } }
                                    Text("$entryLabel (${k.shortFingerprint})")
                                },
                                onClick = { onPick(slot, k.fingerprint); menuOpen = false }
                            )
                        }
                    }
                }
            }
        }
    }
}

// ── 4.8.0 RC8 (item 4n): recipient groups ──────────────────────────────
//
// The groups this key is in, each with a remove button, and Add to group
// (an existing group, or a new one holding this key). State and changes come
// from ui/groups/KeyGroupsItem, which owns the GroupsViewModel.
@Composable
fun KeyGroupsSection(
    memberOf: List<com.pgpony.android.data.groups.RecipientGroup>,
    otherGroups: List<com.pgpony.android.data.groups.RecipientGroup>,
    onAdd: (com.pgpony.android.data.groups.RecipientGroup) -> Unit,
    onRemove: (com.pgpony.android.data.groups.RecipientGroup) -> Unit,
    onNewGroup: () -> Unit
) {
    SectionGroup(title = stringResource(R.string.key_detail_section_groups)) {
        if (memberOf.isEmpty()) {
            Text(
                text = stringResource(R.string.key_detail_groups_none),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
            )
        } else {
            memberOf.forEach { group ->
                Row(
                    modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = group.name,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = { onRemove(group) }) {
                        Icon(
                            Icons.Filled.Close,
                            contentDescription = stringResource(R.string.key_detail_groups_remove_cd, group.name),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
        var menuOpen by remember { mutableStateOf(false) }
        Box {
            ActionRow(
                icon = Icons.Filled.GroupAdd,
                label = stringResource(R.string.key_detail_groups_add),
                onClick = { menuOpen = true }
            )
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                otherGroups.forEach { group ->
                    DropdownMenuItem(
                        text = { Text(group.name) },
                        onClick = { menuOpen = false; onAdd(group) }
                    )
                }
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.key_detail_groups_new)) },
                    onClick = { menuOpen = false; onNewGroup() }
                )
            }
        }
    }
}
