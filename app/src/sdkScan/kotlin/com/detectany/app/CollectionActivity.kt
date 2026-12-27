package com.detectany.app

import android.view.MotionEvent
import androidx.activity.ComponentActivity

/** Only the opt-in debug route forwards foreground input to the SDK's scalar window. */
abstract class CollectionActivity : ComponentActivity() {
    override fun onResume() {
        super.onResume()
        screenSession.resume(this)
    }

    override fun onPause() {
        screenSession.pause(this)
        super.onPause()
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        screenSession.onMotionEvent(this, ev)
        return super.dispatchTouchEvent(ev)
    }
}
