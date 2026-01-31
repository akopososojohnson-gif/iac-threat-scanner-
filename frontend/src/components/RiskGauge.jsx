import { motion } from 'framer-motion'
import { AlertTriangle, Shield, CheckCircle } from 'lucide-react'

function RiskGauge({ score }) {
  // Determine color and icon based on score
  const getStatus = (score) => {
    if (score >= 9) return { color: 'text-red-500', bg: 'bg-red-500', label: 'CRITICAL', icon: AlertTriangle }
    if (score >= 7) return { color: 'text-orange-500', bg: 'bg-orange-500', label: 'HIGH', icon: AlertTriangle }
    if (score >= 4) return { color: 'text-yellow-500', bg: 'bg-yellow-500', label: 'MEDIUM', icon: AlertTriangle }
    return { color: 'text-green-500', bg: 'bg-green-500', label: 'LOW', icon: CheckCircle }
  }

  const status = getStatus(score)
  const Icon = status.icon
  
  // Calculate rotation for gauge (0-180 degrees)
  const rotation = (score / 10) * 180

  return (
    <div className="flex flex-col items-center">
      {/* Gauge */}
      <div className="relative w-48 h-24 overflow-hidden mb-4">
        {/* Background arc */}
        <div className="absolute inset-0 rounded-t-full bg-white/5" />
        
        {/* Colored arc */}
        <motion.div
          className={`absolute inset-0 rounded-t-full ${status.bg} opacity-20`}
          initial={{ scale: 0 }}
          animate={{ scale: 1 }}
          transition={{ duration: 0.5, delay: 0.2 }}
        />
        
        {/* Progress arc */}
        <svg className="absolute inset-0 w-full h-full" viewBox="0 0 100 50">
          <motion.path
            d="M 10 50 A 40 40 0 0 1 90 50"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            className={status.color}
            initial={{ pathLength: 0 }}
            animate={{ pathLength: score / 10 }}
            transition={{ duration: 1, ease: "easeOut" }}
          />
        </svg>
        
        {/* Needle */}
        <motion.div
          className="absolute bottom-0 left-1/2 w-1 h-20 origin-bottom"
          style={{ marginLeft: '-2px' }}
          initial={{ rotate: 0 }}
          animate={{ rotate: rotation - 90 }}
          transition={{ duration: 1, ease: "easeOut", delay: 0.3 }}
        >
          <div className={`w-full h-full ${status.bg} rounded-full`} />
          <div className={`absolute bottom-0 left-1/2 -translate-x-1/2 w-4 h-4 ${status.bg} rounded-full`} />
        </motion.div>
      </div>

      {/* Score Display */}
      <div className="text-center">
        <motion.div
          className="text-5xl font-bold text-white mb-1"
          initial={{ opacity: 0, scale: 0.5 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5, delay: 0.5 }}
        >
          {score.toFixed(1)}
          <span className="text-lg text-gray-400">/10</span>
        </motion.div>
        
        <motion.div
          className={`flex items-center justify-center gap-2 ${status.color}`}
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.6 }}
        >
          <Icon className="w-5 h-5" />
          <span className="font-semibold">{status.label} RISK</span>
        </motion.div>
      </div>
    </div>
  )
}

export default RiskGauge
