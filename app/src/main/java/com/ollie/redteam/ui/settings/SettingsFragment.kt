package com.ollie.redteam.ui.settings

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.ollie.redteam.databinding.FragmentSettingsBinding
import com.ollie.redteam.crypto.CryptoModule
import kotlinx.coroutines.launch

class SettingsFragment : Fragment() {
    private var _binding: FragmentSettingsBinding? = null
    private val binding get() = _binding!!
    private val cryptoModule by lazy { CryptoModule.getInstance(requireContext()) }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentSettingsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.btnClearSecureStorage.setOnClickListener { clearSecureStorage() }
        binding.btnGenerateKeypair.setOnClickListener { generateKeypair() }
        binding.btnTestCrypto.setOnClickListener { testCrypto() }
        binding.btnWipeAll.setOnClickListener { confirmWipe() }

        loadInfo()
    }

    private fun loadInfo() {
        binding.tvAppVersion.text = "RedTeam Toolkit v1.0.0"
        binding.tvBuildDate.text = "Built: 2026-11-27"
        binding.tvArch.text = "Arch: ${System.getProperty("os.arch")}"
        binding.tvApiLevel.text = "API: ${android.os.Build.VERSION.SDK_INT}"
        binding.tvDevice.text = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}"
        binding.tvAndroidVersion.text = "Android ${android.os.Build.VERSION.RELEASE}"
    }

    private fun clearSecureStorage() {
        cryptoModule.clearAllSecure()
        Toast.makeText(requireContext(), "Secure storage cleared", Toast.LENGTH_SHORT).show()
    }

    private fun generateKeypair() {
        lifecycleScope.launch {
            val keypair = cryptoModule.generateKeyPair("EC")
            val pubB64 = android.util.Base64.encodeToString(keypair.publicKey, android.util.Base64.NO_WRAP)
            val privB64 = android.util.Base64.encodeToString(keypair.privateKey, android.util.Base64.NO_WRAP)

            binding.etPublicKey.setText(pubB64)
            binding.etPrivateKey.setText(privB64)

            cryptoModule.storeSecure("keypair_pub", pubB64)
            cryptoModule.storeSecure("keypair_priv", privB64)

            Toast.makeText(requireContext(), "Keypair generated and stored", Toast.LENGTH_SHORT).show()
        }
    }

    private fun testCrypto() {
        lifecycleScope.launch {
            val testData = "RedTeam Test Data ${System.currentTimeMillis()}"
            val context = "test_${System.currentTimeMillis()}"

            val encrypted = cryptoModule.encrypt(testData, context)
            val decrypted = cryptoModule.decrypt(encrypted, context)

            if (testData == decrypted) {
                Toast.makeText(requireContext(), "Crypto test PASSED", Toast.LENGTH_SHORT).show()
                binding.tvCryptoStatus.text = "Status: OK"
                binding.tvCryptoStatus.setTextColor(0xFF00FF00.toInt())
            } else {
                Toast.makeText(requireContext(), "Crypto test FAILED", Toast.LENGTH_SHORT).show()
                binding.tvCryptoStatus.text = "Status: FAILED"
                binding.tvCryptoStatus.setTextColor(0xFFFF0000.toInt())
            }
        }
    }

    private fun confirmWipe() {
        androidx.appcompat.app.AlertDialog.Builder(requireContext())
            .setTitle("Wipe All Data")
            .setMessage("This will delete ALL data including secure storage, databases, and logs. Cannot be undone.")
            .setPositiveButton("WIPE") { _, _ ->
                cryptoModule.clearAllSecure()
                requireContext().deleteDatabase("postexploit.db")
                requireContext().getSharedPreferences("implant", android.content.Context.MODE_PRIVATE).edit().clear().apply()
                val filesDir = requireContext().filesDir
                filesDir.listFiles()?.forEach { it.delete() }
                val cacheDir = requireContext().cacheDir
                cacheDir.listFiles()?.forEach { it.delete() }
                Toast.makeText(requireContext(), "Complete wipe performed", Toast.LENGTH_LONG).show()
                loadInfo()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}