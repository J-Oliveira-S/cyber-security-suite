from fpdf import FPDF
from datetime import datetime

class PDFReport(FPDF):
    def header(self):
        # Logo da sua empresa (coloque um arquivo logo.png na pasta)
        # self.image('logo.png', 10, 8, 33)
        self.set_font('Arial', 'B', 15)
        self.cell(80)
        self.cell(30, 10, 'Relatório de Segurança Cibernética', 0, 0, 'C')
        self.ln(20)

    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.cell(0, 10, f'Página {self.page_no()}', 0, 0, 'C')

def create_pdf(text_content, filename):
    pdf = PDFReport()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    
    # Adiciona o texto do relatório linha a linha
    for line in text_content.split('\n'):
        # Tratamento simples para caracteres latin-1 vs utf-8
        clean_line = line.encode('latin-1', 'replace').decode('latin-1')
        pdf.multi_cell(0, 10, clean_line)
        
    pdf_filename = filename.replace('.txt', '.pdf')
    pdf.output(pdf_filename)
    return pdf_filename