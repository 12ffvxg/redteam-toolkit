package com.ollie.redteam

import android.app.Application
import com.ollie.redteam.crypto.CryptoModule
import com.ollie.redteam.implant.ImplantModule
import com.ollie.redteam.network.NetworkModule
import com.ollie.redteam.exploit.ExploitModule
import com.ollie.redteam.postexploit.PostExploitModule

class RedTeamApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        // Initialize all modules
        CryptoModule.getInstance(this)
        NetworkModule.getInstance(this)
        ExploitModule.getInstance(this)
        ImplantModule.getInstance(this)
        PostExploitModule.getInstance(this)
    }
}