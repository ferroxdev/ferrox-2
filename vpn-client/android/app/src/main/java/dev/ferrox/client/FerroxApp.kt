package dev.ferrox.client

import android.app.Application
import dev.ferrox.client.data.SubscriptionScheduler

class FerroxApp : Application() {
    override fun onCreate() {
        super.onCreate()
        SubscriptionScheduler.schedule(this)
    }
}
