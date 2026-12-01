import { createContext, useContext, useEffect, useState } from "react";
import { api } from "./api.js";

const Ctx = createContext(null);
export const useAuth = () => useContext(Ctx);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get("/auth/me")
      .catch(() => api.post("/auth/guest"))
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  const login = async (email, password) => setUser(await api.post("/auth/login", { email, password }));
  const register = async (name, email, password) => setUser(await api.post("/auth/register", { name, email, password }));
  const logout = async () => {
    await api.post("/auth/logout");
    try {
      setUser(await api.post("/auth/guest"));
    } catch {
      setUser(null);
    }
  };

  return <Ctx.Provider value={{ user, loading, login, register, logout }}>{children}</Ctx.Provider>;
}
