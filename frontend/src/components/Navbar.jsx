import { Link, useLocation } from 'react-router-dom'
import { motion } from 'framer-motion'
import { Shield, Upload, Info, LogOut, Home, User, History } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

function Navbar({ onLogout }) {
  const location = useLocation()
  const { user } = useAuth()
  
  const navItems = [
    { path: '/dashboard', label: 'Dashboard', icon: Home },
    { path: '/analysis', label: 'Analysis', icon: Upload },
    { path: '/history', label: 'History', icon: History },
    { path: '/about', label: 'About', icon: Info },
  ]

  return (
    <nav className="sticky top-0 z-50 bg-slate-900/80 backdrop-blur-lg border-b border-white/10">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo */}
          <Link to="/dashboard" className="flex items-center gap-3">
            <motion.div 
              className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center"
              whileHover={{ scale: 1.05, rotate: 5 }}
            >
              <Shield className="w-5 h-5 text-white" />
            </motion.div>
            <span className="font-bold text-xl hidden sm:block text-white">
              IaC <span className="bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">Scanner</span>
            </span>
          </Link>

          {/* Navigation */}
          <div className="flex items-center gap-1">
            {navItems.map((item) => {
              const isActive = location.pathname === item.path
              const Icon = item.icon
              
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={`relative px-4 py-2 rounded-lg flex items-center gap-2 transition-all duration-200 ${
                    isActive 
                      ? 'text-white' 
                      : 'text-gray-400 hover:text-white hover:bg-white/5'
                  }`}
                >
                  {isActive && (
                    <motion.div
                      layoutId="activeNav"
                      className="absolute inset-0 bg-white/10 rounded-lg"
                      transition={{ type: "spring", stiffness: 500, damping: 30 }}
                    />
                  )}
                  <span className="relative flex items-center gap-2">
                    <Icon className="w-4 h-4" />
                    <span className="hidden sm:inline">{item.label}</span>
                  </span>
                </Link>
              )
            })}
          </div>

          {/* User & Logout */}
          <div className="flex items-center gap-4">
            {user && (
              <Link 
                to="/profile"
                className={`flex items-center gap-2 px-3 py-2 rounded-lg transition-all ${
                  location.pathname === '/profile'
                    ? 'text-white bg-white/10'
                    : 'text-gray-400 hover:text-white hover:bg-white/5'
                }`}
              >
                <User className="w-4 h-4" />
                <span className="hidden md:inline">{user.username}</span>
              </Link>
            )}
            <motion.button
              onClick={onLogout}
              className="flex items-center gap-2 px-4 py-2 text-gray-400 hover:text-red-400 transition-colors"
              whileHover={{ scale: 1.05 }}
              whileTap={{ scale: 0.95 }}
            >
              <LogOut className="w-4 h-4" />
              <span className="hidden sm:inline">Logout</span>
            </motion.button>
          </div>
        </div>
      </div>
    </nav>
  )
}

export default Navbar
