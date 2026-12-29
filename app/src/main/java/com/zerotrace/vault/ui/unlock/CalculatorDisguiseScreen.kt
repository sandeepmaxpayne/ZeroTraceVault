package com.zerotrace.vault.ui.unlock

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.theme.VaultMonoFamily
import java.util.Locale

/**
 * Disguised compact Light Calculator screen (Blueprint v4 Section 9B).
 * Performs real arithmetic and silently unlocks the Vault login screen when the user
 * enters the configured secret formula (default: "1337=").
 */
@Composable
fun CalculatorDisguiseScreen(
    secretFormula: String,
    onRevealVault: () -> Unit
) {
    var display by remember { mutableStateOf("0") }
    var rawSequence by remember { mutableStateOf("") }
    var operandA by remember { mutableStateOf<Double?>(null) }
    var pendingOp by remember { mutableStateOf<String?>(null) }
    var freshEntry by remember { mutableStateOf(true) }

    fun evaluate(a: Double, b: Double, op: String): Double = when (op) {
        "+" -> a + b
        "−" -> a - b
        "×" -> a * b
        "÷" -> if (b == 0.0) Double.NaN else a / b
        else -> b
    }

    fun formatNum(v: Double): String {
        if (v.isNaN() || v.isInfinite()) return "Error"
        return if (v % 1.0 == 0.0 && v in -1e12..1e12) {
            v.toLong().toString()
        } else {
            String.format(Locale.US, "%.6f", v).trimEnd('0').trimEnd('.')
        }
    }

    fun onKey(key: String) {
        rawSequence = (rawSequence + key).takeLast(16)
        if (secretFormula.isNotBlank() && rawSequence.endsWith(secretFormula)) {
            rawSequence = ""
            onRevealVault()
            return
        }

        when (key) {
            "C" -> {
                display = "0"
                operandA = null
                pendingOp = null
                freshEntry = true
                rawSequence = ""
            }
            "+", "−", "×", "÷" -> {
                val curr = display.toDoubleOrNull() ?: 0.0
                if (operandA != null && pendingOp != null && !freshEntry) {
                    val res = evaluate(operandA!!, curr, pendingOp!!)
                    display = formatNum(res)
                    operandA = res
                } else {
                    operandA = curr
                }
                pendingOp = key
                freshEntry = true
            }
            "=" -> {
                val curr = display.toDoubleOrNull() ?: return
                if (operandA != null && pendingOp != null) {
                    val res = evaluate(operandA!!, curr, pendingOp!!)
                    display = formatNum(res)
                    operandA = null
                    pendingOp = null
                    freshEntry = true
                }
            }
            "." -> {
                if (freshEntry) {
                    display = "0."
                    freshEntry = false
                } else if (!display.contains('.')) {
                    display += "."
                }
            }
            else -> {
                display = if (freshEntry || display == "0") key else (display + key).take(14)
                freshEntry = false
            }
        }
    }

    val rows = listOf(
        listOf("C", "÷", "×", "−"),
        listOf("7", "8", "9", "+"),
        listOf("4", "5", "6", "="),
        listOf("1", "2", "3", "."),
        listOf("0")
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(16.dp),
        verticalArrangement = Arrangement.Bottom
    ) {
        Text(
            text = "Calculator",
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 12.dp)
        )
        VaultCard(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 28.dp),
                contentAlignment = Alignment.CenterEnd
            ) {
                Text(
                    text = display,
                    fontFamily = VaultMonoFamily,
                    fontSize = 42.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.End,
                    maxLines = 1
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        rows.forEach { row ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 5.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                row.forEach { label ->
                    val isOp = label in setOf("+", "−", "×", "÷", "=")
                    val isClear = label == "C"
                    val container = when {
                        label == "=" -> MaterialTheme.colorScheme.primary
                        isOp -> MaterialTheme.colorScheme.surfaceVariant
                        isClear -> MaterialTheme.colorScheme.error.copy(alpha = 0.12f)
                        else -> MaterialTheme.colorScheme.surface
                    }
                    val content = when {
                        label == "=" -> MaterialTheme.colorScheme.onPrimary
                        isClear -> MaterialTheme.colorScheme.error
                        isOp -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.onSurface
                    }
                    Button(
                        onClick = { onKey(label) },
                        modifier = Modifier
                            .weight(if (label == "0") 1f else 1f)
                            .height(64.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = container,
                            contentColor = content
                        ),
                        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                    ) {
                        Text(label, fontSize = 22.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}
