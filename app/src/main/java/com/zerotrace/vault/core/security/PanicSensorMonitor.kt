package com.zerotrace.vault.core.security

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import kotlin.math.sqrt

/**
 * Monitors accelerometer (face-down & shake) and proximity sensors to trigger instant
 * panic RAM wipe and vault lock (Blueprint v4 Section 8D & 9B).
 */
class PanicSensorMonitor(
    context: Context,
    private val shakeThresholdG: Float = 2.8f,
    private val enableFaceDown: Boolean = true,
    private val onPanicLock: () -> Unit
) : SensorEventListener {

    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val accelerometer = sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val proximity = sensorManager?.getDefaultSensor(Sensor.TYPE_PROXIMITY)

    private var nearDetected = false
    private var lastTriggerMs = 0L
    private var active = false

    fun start() {
        if (active || sensorManager == null) return
        active = true
        accelerometer?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        proximity?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
    }

    fun stop() {
        if (!active || sensorManager == null) return
        active = false
        sensorManager.unregisterListener(this)
    }

    override fun onSensorChanged(event: SensorEvent) {
        val now = System.currentTimeMillis()
        if (now - lastTriggerMs < 1_500L) return

        when (event.sensor.type) {
            Sensor.TYPE_PROXIMITY -> {
                val maxRange = event.sensor.maximumRange.coerceAtLeast(1f)
                nearDetected = event.values[0] < maxRange * 0.5f
            }
            Sensor.TYPE_ACCELEROMETER -> {
                val ax = event.values[0]
                val ay = event.values[1]
                val az = event.values[2]
                val gForce = sqrt(ax * ax + ay * ay + az * az) / SensorManager.GRAVITY_EARTH

                if (gForce >= shakeThresholdG) {
                    lastTriggerMs = now
                    onPanicLock()
                } else if (enableFaceDown && az < -8.8f && nearDetected) {
                    lastTriggerMs = now
                    onPanicLock()
                }
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
}
