import datetime

from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship

from app.config.database import Base

# Modèle de données pour les logs d'exécution des commandes SSH
class CommandLog(Base):
    __tablename__ = "command_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    target_hostname = Column(String(255), nullable=False, index=True)
    command = Column(String(255), nullable=False)
    status = Column(String(50), nullable=False)
    output_preview = Column(Text, nullable=True) # Store a preview of the command output (e.g., first 500 characters)
    executed_at = Column(DateTime, default=datetime.datetime.now(datetime.timezone.utc))
    
    user = relationship("User", back_populates="logs")