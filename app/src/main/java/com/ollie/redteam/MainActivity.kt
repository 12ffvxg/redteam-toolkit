package com.ollie.redteam

import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.navigation.NavController
import androidx.navigation.fragment.NavHostFragment
import androidx.navigation.ui.AppBarConfiguration
import androidx.navigation.ui.setupActionBarWithNavController
import androidx.navigation.ui.setupWithNavController
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.ollie.redteam.databinding.ActivityMainBinding
import com.ollie.redteam.network.NetworkModule
import com.ollie.redteam.exploit.ExploitModule
import com.ollie.redteam.implant.ImplantModule
import com.ollie.redteam.postexploit.PostExploitModule
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var navController: NavController
    private val networkModule by lazy { NetworkModule.getInstance(this) }
    private val exploitModule by lazy { ExploitModule.getInstance(this) }
    private val implantModule by lazy { ImplantModule.getInstance(this) }
    private val postExploitModule by lazy { PostExploitModule.getInstance(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val navHostFragment = supportFragmentManager.findFragmentById(R.id.nav_host_fragment) as NavHostFragment
        navController = navHostFragment.navController

        val appBarConfiguration = AppBarConfiguration(
            setOf(R.id.nav_scanner, R.id.nav_exploit, R.id.nav_implant, R.id.nav_postexploit, R.id.nav_settings)
        )

        setupActionBarWithNavController(navController, appBarConfiguration)
        binding.bottomNav.setupWithNavController(navController)

        binding.bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_scanner -> {
                    binding.bottomNav.selectedItemId = R.id.nav_scanner
                    true
                }
                R.id.nav_exploit -> {
                    binding.bottomNav.selectedItemId = R.id.nav_exploit
                    true
                }
                R.id.nav_implant -> {
                    binding.bottomNav.selectedItemId = R.id.nav_implant
                    true
                }
                R.id.nav_postexploit -> {
                    binding.bottomNav.selectedItemId = R.id.nav_postexploit
                    true
                }
                R.id.nav_settings -> {
                    binding.bottomNav.selectedItemId = R.id.nav_settings
                    true
                }
                else -> false
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        return navController.navigateUp() || super.onSupportNavigateUp()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.main_menu, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_about -> {
                Toast.makeText(this, "RedTeam Toolkit v1.0.0\nBuilt by Olivia", Toast.LENGTH_SHORT).show()
                true
            }
            R.id.action_kill_switch -> {
                killSwitch()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private fun killSwitch() {
        lifecycleScope.launch {
            networkModule.cancel()
            exploitModule.cancel()
            implantModule.stop()
            Toast.makeText(this@MainActivity, "All modules stopped. Kill switch engaged.", Toast.LENGTH_SHORT).show()
        }
    }
}