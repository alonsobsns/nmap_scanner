import tkinter as tk
from tkinter import ttk, messagebox
import ipaddress
from threading import Thread, Event
from queue import Queue
import subprocess
import platform
import socket
import re

class NmapNetworkScanner:
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Nmap Scanner")
        self.root.geometry("1000x800")
        
        # Variáveis de controle
        self.stop_event = Event()
        self.result_queue = Queue()
        self.current_ip_queue = Queue()
        self.scan_thread = None
        self.scan_active = False
        
        # Configurações
        self.timeout = 2
        self.nmap_installed = self.check_nmap_installed()
        
        # Interface
        self.create_widgets()
        self.setup_ui_updater()

    def check_nmap_installed(self):
        """Verifica se o Nmap está instalado"""
        try:
            if platform.system().lower() == "windows":
                command = ['where', 'nmap']
            else:
                command = ['which', 'nmap']
                
            result = subprocess.run(command, capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False

    def create_widgets(self):
        # Frame de configuração
        config_frame = ttk.LabelFrame(self.root, text="Configurações", padding=10)
        config_frame.pack(fill=tk.X, padx=10, pady=5)

        # Campo para range de IP
        ttk.Label(config_frame, text="Range de IP (ex: 192.168.1.0/24):").grid(row=0, column=0, sticky=tk.W)
        self.range_var = tk.StringVar()
        ttk.Entry(config_frame, textvariable=self.range_var, width=25).grid(row=0, column=1, sticky=tk.W, padx=5)

        # Timeout
        ttk.Label(config_frame, text="Timeout (segundos):").grid(row=1, column=0, sticky=tk.W)
        self.timeout_var = tk.IntVar(value=2)
        ttk.Spinbox(config_frame, from_=1, to=10, textvariable=self.timeout_var, width=5).grid(row=1, column=1, sticky=tk.W, padx=5)

        # Status do Nmap
        if not self.nmap_installed:
            ttk.Label(config_frame, text="Nmap não encontrado! Instale o Nmap para usar este aplicativo.", foreground="red").grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=5)

        # Botões
        button_frame = ttk.Frame(self.root)
        button_frame.pack(fill=tk.X, padx=10, pady=5)

        self.scan_button = ttk.Button(button_frame, text="Iniciar Varredura", command=self.start_scan, state=tk.NORMAL if self.nmap_installed else tk.DISABLED)
        self.scan_button.pack(side=tk.LEFT, padx=5)

        self.stop_button = ttk.Button(button_frame, text="Parar", command=self.stop_scan, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)

        # Progresso
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(self.root, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill=tk.X, padx=10, pady=5)
        
        # Label para mostrar o IP atual sendo verificado
        self.current_ip_var = tk.StringVar(value="Aguardando início da varredura...")
        self.current_ip_label = ttk.Label(self.root, textvariable=self.current_ip_var, font=('Arial', 10))
        self.current_ip_label.pack(pady=5)

        # Resultados
        result_frame = ttk.LabelFrame(self.root, text="Resultados", padding=10)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Colunas fixas: IP, Portas, Serviço, Status
        self.columns = ("IP", "Portas", "Serviço", "Status")
        
        self.tree = ttk.Treeview(result_frame, columns=self.columns, show="headings")
        
        # Configurar colunas
        for col in self.columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=150, stretch=tk.YES if col in ["Serviço", "Portas"] else tk.NO)
        
        scrollbar = ttk.Scrollbar(result_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def setup_ui_updater(self):
        """Atualiza a interface com os resultados da fila"""
        try:
            # Atualizar resultados da varredura
            while not self.result_queue.empty():
                result = self.result_queue.get_nowait()
                self.tree.insert("", tk.END, values=result)
                
            # Atualizar IP atual sendo verificado
            if not self.current_ip_queue.empty():
                current_ip = self.current_ip_queue.get_nowait()
                self.current_ip_var.set(current_ip)
                
            # Atualizar mensagem final se o scan terminou
            if not self.scan_active and "Varredura concluída" not in self.current_ip_var.get():
                self.current_ip_var.set("Varredura concluída")
                
        except:
            pass
        
        if not self.stop_event.is_set():
            self.root.after(100, self.setup_ui_updater)

    def start_scan(self):
        """Inicia o processo de varredura"""
        ip_range = self.range_var.get().strip()
        
        if not ip_range:
            messagebox.showerror("Erro", "Por favor, informe o range de IP (ex: 192.168.1.0/24)")
            return
            
        try:
            network = ipaddress.IPv4Network(ip_range, strict=False)
            self.timeout = self.timeout_var.get()
            
            # Limpar resultados anteriores
            for item in self.tree.get_children():
                self.tree.delete(item)
                
            # Configurar interface
            self.stop_event.clear()
            self.scan_active = True
            self.scan_button.config(state=tk.DISABLED)
            self.stop_button.config(state=tk.NORMAL)
            self.progress_var.set(0)
            self.current_ip_var.set(f"Iniciando varredura em {ip_range}...")
            
            # Iniciar varredura em thread separada
            self.scan_thread = Thread(target=self.run_nmap_scan, args=(network,), daemon=True)
            self.scan_thread.start()
            
        except ValueError as e:
            messagebox.showerror("Erro", f"Range de IP inválido: {e}\nUse o formato como 192.168.1.0/24")

    def stop_scan(self):
        """Para a varredura em andamento"""
        self.stop_event.set()
        self.scan_active = False
        self.reset_interface()

    def reset_interface(self):
        """Reativa a interface após varredura"""
        self.scan_button.config(state=tk.NORMAL if self.nmap_installed else tk.DISABLED)
        self.stop_button.config(state=tk.DISABLED)
        self.scan_active = False
        self.current_ip_queue.put("Varredura concluída")

    def run_nmap_scan(self, network):
        """Executa a varredura combinada de host discovery e port scan"""
        try:
            ip_range = str(network)
            self.current_ip_queue.put(f"Executando varredura em {ip_range}")
            
            # Comando Nmap que combina host discovery e port scan
            command = ['nmap', '-T4', '-F', '--open', ip_range]
            
            # Executar e capturar saída
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            current_ip = ""
            
            for line in process.stdout:
                if self.stop_event.is_set():
                    process.terminate()
                    break
                    
                line = line.strip()
                
                # Processar linhas com informações de hosts
                if "Nmap scan report for" in line:
                    ip_match = re.search(r'Nmap scan report for (\S+)', line)
                    if ip_match:
                        current_ip = ip_match.group(1)
                        self.current_ip_queue.put(f"Verificando host: {current_ip}")
                
                # Processar portas abertas
                elif re.match(r'^\d+/', line):
                    port_match = re.match(r'^(\d+)/(\w+)\s+(\w+)\s+(.+)', line)
                    if port_match and current_ip:
                        port = port_match.group(1)
                        state = port_match.group(2)
                        service = port_match.group(4)
                        
                        # Adicionar resultado à fila
                        self.result_queue.put((current_ip, port, service, state))
            
            # Esperar o processo terminar
            process.wait()
            
            # Finalização
            self.scan_active = False
            self.root.after(0, self.reset_interface)
            
        except Exception as e:
            self.current_ip_queue.put(f"Erro: {str(e)}")
            self.scan_active = False
            self.root.after(0, lambda: messagebox.showerror("Erro", f"Falha na varredura: {str(e)}"))
            self.root.after(0, self.reset_interface)

def main():
    root = tk.Tk()
    app = NmapNetworkScanner(root)
    root.mainloop()

if __name__ == "__main__":
    main()
