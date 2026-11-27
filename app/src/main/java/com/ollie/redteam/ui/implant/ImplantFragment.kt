package com.ollie.redteam.ui.implant

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.ollie.redteam.databinding.FragmentImplantBinding
import com.ollie.redteam.implant.ImplantModule
import com.ollie.redteam.implant.C2Config
import kotlinx.coroutines.launch

class ImplantFragment : Fragment() {
    private var _binding: FragmentImplantBinding? = null
    private val binding get() = _binding!!
    private val implantModule by lazy { ImplantModule.getInstance(requireContext()) }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentImplantBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.btnStartImplant.setOnClickListener { startImplant() }
        binding.btnStopImplant.setOnClickListener { stopImplant() }
        binding.btnSelfDestruct.setOnClickListener { confirmSelfDestruct() }

        observeStatus()
    }

    private fun startImplant() {
        val serverUrl = binding.etServerUrl.text.toString().trim()
        val serverPort = binding.etServerPort.text.toString().toIntOrNull()
        val useTls = binding.swUseTls.isChecked
        val callbackInterval = binding.etCallbackInterval.text.toString().toLongOrNull() ?: 30000
        val jitterPercent = binding.etJitter.text.toString().toIntOrNull() ?: 20
        val killDate = binding.etKillDate.text.toString().toLongOrNull()

        if (serverUrl.isBlank() || serverPort == null) {
            Toast.makeText(requireContext(), "Enter C2 server URL and port", Toast.LENGTH_SHORT).show()
            return
        }

        val config = C2Config(
            serverUrl = serverUrl,
            serverPort = serverPort,
            useTls = useTls,
            callbackInterval = callbackInterval,
            jitterPercent = jitterPercent,
            killDate = killDate ?: 0
        )

        implantModule.initialize(config)
        implantModule.start(requireActivity().getService(ImplantModule.ImplantService::class.java))

        binding.btnStartImplant.isEnabled = false
        binding.btnStopImplant.isEnabled = true
        binding.etServerUrl.isEnabled = false
        binding.etServerPort.isEnabled = false
        binding.swUseTls.isEnabled = false
        binding.etCallbackInterval.isEnabled = false
        binding.etJitter.isEnabled = false
        binding.etKillDate.isEnabled = false

        Toast.makeText(requireContext(), "Implant started", Toast.LENGTH_SHORT).show()
    }

    private fun stopImplant() {
        implantModule.stop()

        binding.btnStartImplant.isEnabled = true
        binding.btnStopImplant.isEnabled = false
        binding.etServerUrl.isEnabled = true
        binding.etServerPort.isEnabled = true
        binding.swUseTls.isEnabled = true
        binding.etCallbackInterval.isEnabled = true
        binding.etJitter.isEnabled = true
        binding.etKillDate.isEnabled = true

        Toast.makeText(requireContext(), "Implant stopped", Toast.LENGTH_SHORT).show()
    }

    private fun confirmSelfDestruct() {
        androidx.appcompat.app.AlertDialog.Builder(requireContext())
            .setTitle("Self-Destruct")
            .setMessage("This will permanently delete all implant data and stop the service. Continue?")
            .setPositiveButton("Yes") { _, _ ->
                implantModule.stop()
                Toast.makeText(requireContext(), "Self-destruct initiated", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("No", null)
            .show()
    }

    private fun observeStatus() {
        lifecycleScope.launch {
            implantModule.status.collect { status ->
                binding.tvConnected.text = if (status.connected) "CONNECTED" else "DISCONNECTED"
                binding.tvConnected.setTextColor(if (status.connected) 0xFF00FF00.toInt() else 0xFFFF0000.toInt())
                binding.tvLastCallback.text = "Last: ${if (status.lastCallback > 0) java.text.SimpleDateFormat("HH:mm:ss").format(java.util.Date(status.lastCallback)) else "Never"}"
                binding.tvNextCallback.text = "Next: ${if (status.nextCallback > 0) java.text.SimpleDateFormat("HH:mm:ss").format(java.util.Date(status.nextCallback)) else "N/A"}"
                binding.tvTasksPending.text = "Pending: ${status.tasksPending}"
                binding.tvTasksCompleted.text = "Completed: ${status.tasksCompleted}"
                binding.tvErrors.text = "Errors: ${status.errors}"
            }
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}